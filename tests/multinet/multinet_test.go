// Package multinet exercises four real userspace cores over loopback.
// Run go test -v -count=1 -timeout=4m ./tests/multinet from the repository root.
// To validate packaged bytes set NORAIN_MULTINET_CLI to the absolute CLI path.
package multinet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const second = "科研组"

type node struct {
	t                *testing.T
	exe, root, alias string
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	check(t, err)
	return b
}

func (n node) path(name string) string {
	if n.alias == "" {
		return filepath.Join(n.root, name)
	}
	return filepath.Join(n.root, "networks", n.alias, name)
}

func (n node) command(ctx context.Context, args ...string) *exec.Cmd {
	prefix := []string{"-dir", n.root}
	if n.alias != "" {
		prefix = append(prefix, "-network", n.alias)
	}
	cmd := exec.CommandContext(ctx, n.exe, append(prefix, args...)...)
	cmd.Dir = filepath.Dir(n.root)
	return cmd
}

func (n node) run(reject bool, args ...string) string {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(n.t.Context(), 22*time.Second)
	defer cancel()
	cmd := n.command(ctx, args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil || (reject && (err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1)) || (!reject && err != nil) {
		n.t.Fatalf("network %q, %s, unexpected result (%v): %.300s", n.alias, args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func (n node) cli(args ...string) string { n.t.Helper(); return n.run(false, args...) }
func (n node) reject(args ...string)     { n.t.Helper(); n.run(true, args...) }

func (n node) blockedByChild(args ...string) {
	n.t.Helper()
	out := n.run(true, append([]string{"upgrade"}, args...)...)
	if !strings.Contains(out, second) {
		n.t.Fatalf("upgrade %s failed for an unrelated reason: %.240s", args[0], out)
	}
}

func query[T any](n node, args ...string) T {
	n.t.Helper()
	var out T
	check(n.t, json.Unmarshal([]byte(n.cli(args...)), &out))
	return out
}

func (n node) id() string {
	_, id, ok := strings.Cut(n.cli("network", "id"), "id=")
	if !ok || len(id) != 64 {
		n.t.Fatal("invalid identity")
	}
	return id
}

func wait(t *testing.T, label string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(400 * time.Millisecond)
	}
	t.Fatal("timed out waiting for", label)
}

// Only children created here are ever signalled. A failure must not leave an
// orphan even when its profile was corrupted by the code under test.
func (n node) start() func() {
	n.t.Helper()
	cmd := n.command(n.t.Context(), "up", "-loopback", "-family", "4")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	check(n.t, cmd.Start())
	done := make(chan struct{})
	var exit error
	go func() { exit = cmd.Wait(); close(done) }()
	n.t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
			<-done
		}
	})
	wait(n.t, "startup", func() bool {
		select {
		case <-done:
			n.t.Fatalf("node exited on startup: %v, %.240s", exit, stderr.String())
		default:
		}
		_, err := os.Stat(n.path("status.json"))
		return err == nil
	})
	if pid := query[struct{ PID int }](n, "upgrade", "health", "-json").PID; pid != cmd.Process.Pid {
		n.t.Fatal("wrong core PID", pid, cmd.Process.Pid)
	}
	return func() {
		n.t.Helper()
		ctx, cancel := context.WithTimeout(n.t.Context(), 24*time.Second)
		defer cancel()
		out, err := n.command(ctx, "stop").CombinedOutput()
		if err != nil {
			_, keyErr := os.Stat(n.path("control.key"))
			select {
			case <-done:
				n.t.Fatalf("stop %q PID %d: %v %.200s; exited=%v, control.key exists=%t, stderr=%.240s", n.alias, cmd.Process.Pid, err, out, exit, keyErr == nil, stderr.String())
			default:
				n.t.Fatalf("stop %q PID %d: %v %.200s; still running, control.key exists=%t", n.alias, cmd.Process.Pid, err, out, keyErr == nil)
			}
		}
		select {
		case <-done:
			if exit != nil {
				n.t.Fatalf("node shutdown: %v, %.240s", exit, stderr.String())
			}
		case <-time.After(12 * time.Second):
			n.t.Fatal("shutdown timeout")
		}
	}
}

type state struct {
	IP    string
	Peers []struct {
		Name, IP, Path string
		Control        bool
	}
	Exits []struct{ Device, State string }
	Allow []string
}

func (n node) ready(ip, peer string) {
	wait(n.t, "direct path to "+peer, func() bool {
		s := query[state](n, "proxy", "list")
		return s.IP == ip && len(s.Peers) == 1 && s.Peers[0].Name == peer && s.Peers[0].Control && strings.HasPrefix(s.Peers[0].Path, "direct/udp4")
	})
}

type job struct{ ID, State string }

func deliver(sender, receiver, other node, root string, marker byte) string {
	t := sender.t
	dir := filepath.Join(root, fmt.Sprintf("source-%d", marker))
	check(t, os.Mkdir(dir, 0700))
	source := filepath.Join(dir, "same.bin")
	data := bytes.Repeat([]byte{marker}, (1<<20)+13)
	check(t, os.WriteFile(source, data, 0600))
	id := sender.cli("file", "send", "-to", "Client", source)
	wait(t, "pending transfer", func() bool {
		for _, j := range query[[]job](receiver, "file", "list") {
			if j.ID == id && j.State == "pending" {
				return true
			}
		}
		return false
	})
	if other.exe != "" {
		other.reject("file", "show", id)
		other.reject("file", "accept", id, root)
	}
	receiver.cli("file", "accept", id, root)
	wait(t, "verified transfer", func() bool {
		return query[job](sender, "file", "show", id).State == "completed"
	})
	hash := sha256.Sum256(read(t, filepath.Join(root, "Norain-"+id, "same.bin")))
	if hash != sha256.Sum256(data) {
		t.Fatal("incorrect network payload")
	}
	alias := sender.alias
	if alias == "" {
		alias = "default"
	}
	t.Logf("PASS network %q same.bin SHA256 %x", alias, hash)
	return id
}

func TestIndependentNetworks(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "norain3")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if input := os.Getenv("NORAIN_MULTINET_CLI"); input != "" {
		if !filepath.IsAbs(input) {
			t.Fatal("set NORAIN_MULTINET_CLI to an absolute path")
		}
		check(t, os.WriteFile(exe, read(t, input), 0700))
	} else {
		cmd := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", exe, "../../cmd/norain")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build CLI: %v %s", err, out)
		}
	}
	a, b := node{t, exe, filepath.Join(root, "Owner profile"), ""}, node{t, exe, filepath.Join(root, "Client profile"), ""}
	x, y := a, b
	x.alias, y.alias = second, second
	t.Logf("%s SHA256 %x", a.cli("version"), sha256.Sum256(read(t, exe)))
	for _, n := range []node{a, b} {
		n.cli("networks", "add", second)
		n.reject("networks", "add", second)
		n.reject("-network", "../escape", "network", "create", "-name", "Owner")
		n.reject("-network", "missing", "network", "create", "-name", "Owner")
	}
	// Reserve both listening ports until their respective owners actually start.
	ports := make([]net.Listener, 2)
	signatures := map[string]bool{}
	for i, pair := range [][2]node{{a, b}, {x, y}} {
		owner, member := pair[0], pair[1]
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		check(t, err)
		t.Cleanup(func() { _ = l.Close() })
		ports[i] = l
		owner.cli("network", "create", "-name", "Owner", "-addr", l.Addr().String())
		member.cli("network", "request", "-name", "Client")
		ownerID, memberID := owner.id(), member.id()
		signatures[ownerID], signatures[memberID] = true, true
		owner.cli("network", "invite", "-id", memberID, "-file", member.path("Client.request"))
		if i == 1 {
			member.reject("network", "join", "-id", a.id(), "-file", a.path("network.nri"))
		}
		member.cli("network", "join", "-id", ownerID, "-file", owner.path("network.nri"))
	}
	if len(signatures) != 4 || a.cli("-network", "default", "network", "id") != a.cli("network", "id") {
		t.Fatal("network selection or key isolation failed")
	}
	t.Log("PASS separate keys and signed membership, foreign invitation rejected")
	check(t, ports[0].Close())
	stopA := a.start()
	check(t, ports[1].Close())
	stopX := x.start()
	stopB := b.start()
	stopY := y.start()
	for _, owner := range []node{a, x} {
		owner.ready("10.66.0.1", "Client")
	}
	for _, member := range []node{b, y} {
		member.ready("10.66.0.2", "Owner")
	}
	type network struct {
		Name, IP, State string
		DeviceID        string `json:"device_id"`
		Online          bool
	}
	list := query[[]network](b, "networks", "list", "-json")
	ids := map[string]string{"default": b.id(), second: y.id()}
	for _, r := range list {
		if !r.Online || r.State != "member" || r.IP != "10.66.0.2" || ids[r.Name] != r.DeviceID {
			t.Fatal("incorrect networks list")
		}
		delete(ids, r.Name)
	}
	if len(ids) != 0 {
		t.Fatal("missing network")
	}
	y.reject("up", "-loopback", "-family", "4")
	// A group command cannot adopt or terminate a manually launched child.
	before := query[struct{ PID int }](y, "upgrade", "health", "-json")
	b.cli("networks", "start", "-loopback", "-family", "4")
	b.cli("networks", "stop")
	if query[struct{ PID int }](y, "upgrade", "health", "-json") != before {
		t.Fatal("group command replaced the manually started child")
	}
	b.cli("upgrade", "health", "-json")
	b.blockedByChild("health", "-install")
	a.cli("proxy", "provide", "-allow", "Client")
	wait(t, "authorized exit on default only", func() bool {
		s := query[state](b, "proxy", "list")
		return len(s.Exits) == 1 && s.Exits[0].Device == "Owner" && s.Exits[0].State == "ready"
	})
	if len(query[state](x, "proxy", "list").Allow) != 0 || len(query[state](y, "proxy", "list").Exits) != 0 {
		t.Fatal("exit permission leaked")
	}
	t.Log("PASS concurrent same-name/same-IP peers, duplicate launch denied, exit authorization isolated")
	id1 := deliver(a, b, y, root, 'a')
	id2 := deliver(x, y, b, root, 'b')
	for n, want := range map[node]string{a: id1, b: id1, x: id2, y: id2} {
		jobs := query[[]job](n, "file", "list")
		if len(jobs) != 1 || jobs[0].ID != want || jobs[0].State != "completed" {
			t.Fatal("transfer history mixed")
		}
	}
	stopB()
	stopA()
	b.blockedByChild("check")
	b.blockedByChild("check", "-offline")
	b.blockedByChild("check", "-live")
	rejected := filepath.Join(root, "must-not-exist")
	b.blockedByChild("snapshot", "-out", rejected)
	if _, err := os.Lstat(rejected); !os.IsNotExist(err) {
		t.Fatal("rejected snapshot unexpectedly created a destination")
	}
	y.ready("10.66.0.2", "Owner")
	deliver(x, y, node{}, root, 'c')
	t.Log("PASS default stopped, upgrade blocked by active child, second network still transferred")
	stopY()
	stopX()
	b.cli("upgrade", "check", "-offline")
	dest := filepath.Join(root, "private backup")
	b.cli("upgrade", "snapshot", "-out", dest)
	for _, m := range []node{b, y} {
		copy := m
		copy.root = dest
		for _, name := range []string{"device.key", "network.nri", "transfers.json"} {
			if !bytes.Equal(read(t, m.path(name)), read(t, copy.path(name))) {
				t.Fatal("backup mismatch", name)
			}
		}
		for _, name := range []string{"control.key", "core.lock", "write.lock", "status.json", "networks-run.json"} {
			if _, err := os.Lstat(copy.path(name)); !os.IsNotExist(err) {
				t.Fatal("live state in recovery point", name)
			}
		}
	}
	t.Log("PASS offline snapshot retained both networks' keys, memberships and independent transfer histories")
	// A valid roster signed by the other owner has the same IPs and names.
	// It must still invalidate the child and block a parent upgrade.
	original := read(t, y.path("network.nri"))
	wrong := read(t, b.path("network.nri"))
	check(t, os.WriteFile(y.path("network.nri"), wrong, 0600))
	b.blockedByChild("check", "-offline")
	y.reject("network", "list")
	b.cli("network", "list")
	if !bytes.Equal(wrong, read(t, y.path("network.nri"))) {
		t.Fatal("preflight unexpectedly modified a foreign roster")
	}
	check(t, os.WriteFile(y.path("network.nri"), original, 0600))
	b.cli("upgrade", "check", "-offline")
	t.Log("PASS foreign signed child roster blocked parent upgrade without altering either network")
}
