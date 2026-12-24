//go:build !norain_guest || norain_cross

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"norain.local/norain/internal/nrp"
)

const (
	pushName  = "收件/上传文件.bin"
	pullName  = "预置下载文件.bin"
	pushBytes = 128*1024 + 13
	pullBytes = 96*1024 + 7
)

var steps = []string{"file_write", "file_read", "transfer_send", "transfer_get"}

func writeSample(name string, size int) error {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return os.WriteFile(name, b, 0600)
}

func sampleDigest(name string, size int) (string, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	if len(b) != size {
		return "", fmt.Errorf("got %d bytes, expected %d", len(b), size)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// The private keys created by nrp.Init stay in their original OS key stores.
// Only public certificates cross the test link.
func bindIdentity(home, name string, identity nrp.Object) (*nrp.Node, error) {
	network, _ := identity["network"].(string)
	for _, file := range []string{"ca.crt", "device.crt"} {
		pem, _ := identity[file].(string)
		if err := os.WriteFile(filepath.Join(home, file), []byte(pem), 0600); err != nil {
			return nil, err
		}
	}
	if err := nrp.Save(filepath.Join(home, "identity.json"), nrp.Identity{Network: network, Device: name, Role: "client"}); err != nil {
		return nil, err
	}
	return nrp.Load(home)
}

type crossNode struct {
	*nrp.Node
	address nrp.Address
	cmd     *exec.Cmd
}

func startClient(ctx context.Context, exe string, n *nrp.Node) (*crossNode, error) {
	cmd := exec.CommandContext(ctx, exe, "start", "--home", n.Home, "--json")
	cmd.Env = append(os.Environ(), "NORAIN_OWNER_TOKEN=")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	for range 300 {
		a, err := nrp.Local(n)
		if err == nil && a.Host == nrp.Host {
			return &crossNode{n, a, cmd}, nil
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	return nil, fmt.Errorf("%s did not start on loopback", n.Device)
}

func (n *crossNode) call(req nrp.Object) (nrp.Object, error) { return nrp.Call(n.Node, n.address, req) }
func (n *crossNode) stop() error {
	_, err := n.call(nrp.Object{"action": "stop"})
	if err != nil {
		_ = n.cmd.Process.Kill()
	}
	return errors.Join(err, n.cmd.Wait())
}

var errLocalReset = errors.New("test client reset its loopback connection after data")

func resetCode() string {
	if runtime.GOOS == "windows" {
		return "WSAECONNRESET"
	}
	return "ECONNRESET"
}

// Each RPC opens a fresh TCP connection. A zero tag marks EOF on one
// direction of this stream without closing the shared virtio serial port.
func bridge(link io.ReadWriter, tcp *net.TCPConn) error {
	defer tcp.Close()
	if err := tcp.SetDeadline(time.Now().Add(45 * time.Second)); err != nil {
		return err
	}
	const limit = 16*1024 + 1
	sent := make(chan error, 1)
	var received bool
	go func() {
		buf := make([]byte, limit)
		buf[0] = 1
		sentData := false
		for {
			n, err := tcp.Read(buf[1:])
			if n > 0 {
				sentData = true
				if e := nrp.Write(link, buf[:n+1], limit); e != nil {
					sent <- e
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				if sendErr := nrp.Write(link, []byte{0}, limit); sendErr != nil {
					sent <- sendErr
					return
				}
				// Never convert a serial error or a connection with no payload into an EOF.
				if sentData && (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054)) ||
					runtime.GOOS == "linux" && errors.Is(err, syscall.ECONNRESET)) {
					err = errLocalReset
				}
				sent <- err
				return
			}
		}
	}()
	for {
		data, err := nrp.Read(link, limit)
		if err != nil {
			return fmt.Errorf("read serial frame: %w", err)
		}
		if len(data) == 1 && data[0] == 0 {
			// Both NRP endpoints finish on framed data, without an outer TCP FIN.
			// Wait for their TLS teardown before closing the loopback socket.
			err := <-sent
			if err == errLocalReset && !received {
				return errors.New("connection reset without a reply")
			}
			return err
		}
		if len(data) < 2 || data[0] != 1 {
			return errors.New("unexpected serial record")
		}
		received = true
		if _, err := tcp.Write(data[1:]); err != nil {
			return fmt.Errorf("write loopback: %w", err)
		}
	}
}

func senderRPC(link io.ReadWriter, tunnel *net.TCPListener, node *crossNode, req nrp.Object, step string) (nrp.Object, nrp.Object, error) {
	if err := tunnel.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return nil, nil, err
	}
	complete := make(chan struct{})
	var tx nrp.Object
	var callErr error
	go func() {
		tx, callErr = node.call(req)
		close(complete)
	}()
	conn, err := tunnel.AcceptTCP()
	if err != nil {
		select {
		case <-complete:
			return nil, nil, errors.Join(callErr, err)
		default:
			return nil, nil, err
		}
	}
	if err := nrp.Send(link, nrp.Object{"step": step}); err != nil {
		conn.Close()
		return nil, nil, err
	}
	bridgeErr := bridge(link, conn)
	if bridgeErr != nil && bridgeErr != errLocalReset {
		return nil, nil, fmt.Errorf("forward stream: %w", bridgeErr)
	}
	select {
	case <-complete:
		if callErr != nil {
			return nil, nil, callErr
		}
	case <-time.After(30 * time.Second):
		return nil, nil, errors.New("waiting for local RPC reply")
	}
	peer, err := nrp.Receive(link)
	if err != nil {
		return nil, nil, fmt.Errorf("read peer confirmation: %w", err)
	}
	if bridgeErr != nil {
		tx["tcp_close"] = resetCode()
	}
	if peer["step"] != step {
		err = errors.New("wrong guest reply")
	}
	return tx, peer, err
}

func approveExpected(node *crossNode, peer, action string) (string, error) {
	r, err := node.call(nrp.Object{"action": "requests_list"})
	if err != nil {
		return "", err
	}
	grants, _ := r["grants"].([]any)
	for _, raw := range grants {
		g, _ := raw.(nrp.Object)
		if g["actor"] != peer || g["target"] != node.Device || g["action"] != action || g["status"] != "pending" {
			continue
		}
		id, _ := g["id"].(string)
		if id == "" {
			break
		}
		reply, err := node.call(nrp.Object{"action": "grant_approve", "id": id})
		if err != nil {
			return "", err
		}
		approved, _ := reply["grant"].(nrp.Object)
		if approved["id"] != id || approved["status"] != "approved" {
			return "", errors.New("grant approval not confirmed")
		}
		return id, nil
	}
	return "", errors.New("missing expected grant")
}

func initiate(link io.ReadWriter, node *crossNode, peer string, tunnel *net.TCPListener, report nrp.Object) error {
	push, pull := filepath.Join(node.Home, "源文件.bin"), filepath.Join(node.Home, "下载.bin")
	if err := writeSample(push, pushBytes); err != nil {
		return err
	}
	for _, step := range steps {
		req := nrp.Object{"target": peer, "action": step, "path": "direct"}
		switch step {
		case "file_write", "file_read":
			req["action"], req["grant_action"], req["ttl_seconds"] = "request_send", step, 120
		case "transfer_send":
			req["source"], req["target_rel"] = push, pushName
		case "transfer_get":
			req["source_rel"], req["dest"] = pullName, pull
		}
		tx, other, err := senderRPC(link, tunnel, node, req, step)
		if err != nil {
			return fmt.Errorf("%s: %w", step, err)
		}
		if v := tx["tcp_close"]; v != nil {
			report[step+"_initiator_tcp_close"] = v
		}
		if v := other["tcp_close"]; v != nil {
			report[step+"_responder_tcp_close"] = v
		}
		if req["action"] == "request_send" {
			g, _ := tx["grant"].(nrp.Object)
			id, _ := g["id"].(string)
			if id == "" || id != other["grant_id"] {
				return fmt.Errorf("%s approval mismatch", step)
			}
			report[step] = "approved"
			continue
		}
		local, size := push, pushBytes
		if step == "transfer_get" {
			local, size = pull, pullBytes
		}
		hash, err := sampleDigest(local, size)
		if err != nil {
			return err
		}
		if tx["status"] != "completed" || tx["tls"] != "TLS1.3" || tx["path"] != "direct" ||
			tx["verified_bytes"] != float64(size) || tx["sha256"] != hash || other["sha256"] != hash {
			return fmt.Errorf("%s transfer result or file digest mismatch", step)
		}
		otherHash, _ := other["sha256"].(string)
		windowsHash, linuxHash := hash, otherHash
		if node.Device == "C2" {
			windowsHash, linuxHash = linuxHash, windowsHash
		}
		report[step] = nrp.Object{"action": step, "status": tx["status"], "tls": tx["tls"], "path": tx["path"],
			"verified_bytes": tx["verified_bytes"], "windows_sha256": windowsHash, "linux_sha256": linuxHash, "task_id": tx["task_id"]}
	}

	return nrp.Send(link, report)
}

func receiveCalls(link io.ReadWriter, node *crossNode, peer string) error {
	for _, step := range steps {
		req, err := nrp.Receive(link)
		if err != nil {
			return err
		}
		if req["step"] != step {
			return fmt.Errorf("unexpected step, expected %s", step)
		}
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", node.address.Port), 5*time.Second)
		if err != nil {
			return err
		}
		result := nrp.Object{"step": step}
		if bridgeErr := bridge(link, conn.(*net.TCPConn)); bridgeErr != nil {
			if bridgeErr != errLocalReset {
				return fmt.Errorf("%s: %w", step, bridgeErr)
			}
			result["tcp_close"] = resetCode()
		}
		switch step {
		case "file_write", "file_read":
			result["grant_id"], err = approveExpected(node, peer, step)
		case "transfer_send":
			result["sha256"], err = sampleDigest(filepath.Join(node.Home, "files", pushName), pushBytes)
		case "transfer_get":
			result["sha256"], err = sampleDigest(filepath.Join(node.Home, "files", pullName), pullBytes)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", step, err)
		}
		fmt.Println("CROSS", peer, "->", node.Device, step, "ok")
		if err := nrp.Send(link, result); err != nil {
			return err
		}
	}

	return nil
}

func validateSummary(summary nrp.Object, actor string) error {
	if summary["initiator"] != actor || summary["file_write"] != "approved" || summary["file_read"] != "approved" {
		return errors.New("missing cross-platform grant approval")
	}
	for action, size := range map[string]int{"transfer_send": pushBytes, "transfer_get": pullBytes} {
		x, _ := summary[action].(nrp.Object)
		hash, _ := x["windows_sha256"].(string)
		id, _ := x["task_id"].(string)
		if x["action"] != action || id == "" || x["status"] != "completed" || x["tls"] != "TLS1.3" ||
			x["path"] != "direct" || x["verified_bytes"] != float64(size) || len(hash) != 64 || x["linux_sha256"] != hash {
			return fmt.Errorf("invalid %s result for %s", action, actor)
		}
	}
	return nil
}

// Each client initiates a complete upload and download with separately
// requested and approved grants. The same isolated link is reused in order.
func exchangeFiles(ctx context.Context, n *nrp.Node, peer, exe string, link io.ReadWriter, report nrp.Object) (err error) {
	tunnel, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer tunnel.Close()
	if _, err := n.AddStaticPeer(peer + "@" + tunnel.Addr().String()); err != nil {
		return err
	}
	if err := writeSample(filepath.Join(n.Home, "files", pullName), pullBytes); err != nil {
		return err
	}
	node, err := startClient(ctx, exe, n)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, node.stop()) }()
	if err := nrp.Send(link, nrp.Object{"ready": n.Device}); err != nil {
		return err
	}
	ready, err := nrp.Receive(link)
	if err != nil {
		return err
	}
	if ready["ready"] != peer {
		return errors.New("peer not ready")
	}
	for _, actor := range []string{"C1", "C2"} {
		var summary nrp.Object
		if actor == n.Device {
			summary = nrp.Object{"initiator": actor}
			if err := initiate(link, node, peer, tunnel, summary); err != nil {
				return fmt.Errorf("initiator %s: %w", actor, err)
			}
		} else {
			if err := receiveCalls(link, node, peer); err != nil {
				return fmt.Errorf("receiver %s: %w", n.Device, err)
			}
			summary, err = nrp.Receive(link)
			if err != nil {
				return err
			}
		}
		if err := validateSummary(summary, actor); err != nil {
			return err
		}
		report[map[string]string{"C1": "windows_initiated", "C2": "linux_initiated"}[actor]] = summary
	}
	if n.Device == "C1" {
		return nrp.Send(link, nrp.Object{"done": true})
	}
	ack, err := nrp.Receive(link)
	if err != nil {
		return err
	}
	if ack["done"] != true {
		return errors.New("host did not confirm transfer")
	}
	return nil
}
