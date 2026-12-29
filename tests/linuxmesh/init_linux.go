//go:build linux && meshguest

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}

func read(name string) []byte {
	b, err := os.ReadFile(name)
	must(err)
	return b
}

func write(name string, b []byte) { must(os.WriteFile(name, b, 0600)) }

func wait(label string, check func() bool) {
	until := time.Now().Add(40 * time.Second)
	for time.Now().Before(until) {
		if check() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	panic("timeout: " + label)
}

func main() {
	if os.Getpid() != 1 || os.Getenv("NORAIN_DISPOSABLE") != "1" {
		os.Exit(2)
	}
	must(syscall.Mount("proc", "/proc", "proc", 0, ""))
	require(slices.Contains(strings.Fields(string(read("/proc/cmdline"))), "norain.guest=mesh"), "unexpected kernel arguments")
	defer func() {
		if err := recover(); err != nil {
			fmt.Printf("NORAIN_MESH_FAIL %v\n", err)
		}
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	ifaces, err := net.Interfaces()
	must(err)
	require(len(ifaces) == 1 && ifaces[0].Name == "lo", "expected only the guest loopback device")
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(err)
	ifr, err := unix.NewIfreq("lo")
	must(err)
	must(unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr))
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	must(unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr))
	unix.Close(fd)
	must(os.Setenv("HOME", "/tmp"))
	must(os.Setenv("GOMAXPROCS", "2"))
	fmt.Println("Linux", strings.Fields(string(read("/proc/version")))[2], "RAM only, no NIC, user-mode loopback")
	startFixture(ifaces[0].Index)
	candidate := node{dir: "/tmp", bin: "/candidate"}
	v := string(read("/expected"))
	require(candidate.run("version") == "Norain "+v, "candidate version mismatch")
	fmt.Println("candidate version", v)
	for _, legacy := range []string{"3.0.0", "3.0.1"} {
		testPair(legacy, v)
	}
	fmt.Println("NORAIN_MESH_OK")
}

type node struct {
	bin, dir, name string
	cmd            *exec.Cmd
}

func (n *node) run(args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.bin, append([]string{"-dir", n.dir}, args...)...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("%s %s: %v %s", n.bin, args[0], err, b))
	}
	return strings.TrimSpace(string(b))
}
func (n *node) id() string {
	_, id, ok := strings.Cut(n.run("network", "id"), "id=")
	require(ok && len(id) == 64, "invalid identity")
	return id
}

func (n *node) start() {
	n.cmd = exec.Command(n.bin, "-dir", n.dir, "up", "-loopback", "-family", "4")
	n.cmd.Stderr = os.Stderr
	must(n.cmd.Start())
	wait("node "+n.name, func() bool { _, err := os.Stat(n.dir + "/status.json"); return err == nil })
}

func (n *node) stop() {
	n.api("shutdown", nil)
	done := make(chan error, 1)
	go func() { done <- n.cmd.Wait() }()
	select {
	case err := <-done:
		must(err)
	case <-time.After(25 * time.Second):
		panic("node shutdown timed out")
	}
	_, err := os.Stat(n.dir + "/control.key")
	require(os.IsNotExist(err), "control endpoint survived clean shutdown")
}

type state struct {
	Version    int
	IP, Device string
	Peers      []struct {
		Control                          bool
		Path, Negotiation, ControlSource string
		ProtocolVersion                  int
		Capabilities                     []string
	}
	Exits []struct {
		State, Device string
		Reachable     int
	}
	Port         int
	WholeNetwork bool
	Allow        []string
	Jobs         []struct{ ID, State string }
}
type reply struct {
	State          *state
	Message, Error string
}

var local = &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (n *node) api(action string, params map[string]any) reply {
	var ep struct {
		Addr, Token string
		PID         int
	}
	must(json.Unmarshal(read(n.dir+"/control.key"), &ep))
	host, _, err := net.SplitHostPort(ep.Addr)
	must(err)
	require(host == "127.0.0.1" && len(ep.Token) >= 32 && (ep.PID == 0 || ep.PID == n.cmd.Process.Pid), "invalid guest endpoint")
	if params == nil {
		params = map[string]any{}
	}
	params["Action"] = action
	b, err := json.Marshal(params)
	must(err)
	req, err := http.NewRequest("POST", "http://"+ep.Addr+"/api", bytes.NewReader(b))
	must(err)
	req.Header.Set("Authorization", "Bearer "+ep.Token)
	res, err := local.Do(req)
	must(err)
	defer res.Body.Close()
	require(res.StatusCode == 200, "guest API request failed")
	var out reply
	must(json.NewDecoder(res.Body).Decode(&out))
	if out.Error != "" {
		panic(action + " failed: " + out.Error)
	}
	return out
}
func (n *node) state() *state { return n.api("state", nil).State }
func (n *node) job(id string) string {
	for _, j := range n.state().Jobs {
		if j.ID == id {
			return j.State
		}
	}
	return ""
}
func (n *node) send(to *node) {
	name := "from" + n.name + ".bin"
	b := make([]byte, 131077)
	_, err := rand.Read(b)
	must(err)
	source := n.dir + "/" + name
	write(source, b)
	id := n.api("send", map[string]any{"Peer": to.name, "Paths": []string{source}}).Message
	require(id != "" && !strings.Contains(id, "/"), "missing job ID")
	wait("pending "+to.name, func() bool { return to.job(id) == "pending" })
	to.api("accept", map[string]any{"ID": id, "Folder": to.dir})
	wait("complete "+n.name, func() bool { return n.job(id) == "completed" && to.job(id) == "completed" })
	got := read(to.dir + "/Norain-" + id + "/" + name)
	require(sha256.Sum256(got) == sha256.Sum256(b), "SHA256 mismatch")
}

func testPair(v, candidateVersion string) {
	prefix := "/tmp/" + v
	a := node{bin: "/" + v, dir: prefix + "/A", name: "A"}
	b := node{bin: "/" + v, dir: prefix + "/B", name: "B"}
	c := node{bin: "/" + v, dir: prefix + "/C", name: "C"}
	require(a.run("version") == "Norain "+v, "baseline version mismatch")
	fmt.Println("enrollment", v)
	a.run("network", "create", "-name", "A", "-addr", "127.0.0.1:44001")
	b.run("network", "request", "-name", "B")
	c.run("network", "request", "-name", "C")
	aid, bid, cid := a.id(), b.id(), c.id()
	a.run("network", "invite", "-file", b.dir+"/B.request", "-id", bid)
	b.run("network", "join", "-file", a.dir+"/network.nri", "-id", aid)
	roster := read(a.dir + "/network.nri")
	var previousGrant []byte
	// B alone dials A: two runs reverse which executable initiates the channel.
	for _, upgraded := range []*node{&b, &a} {
		upgraded.bin = "/candidate"
		require(a.id() == aid && b.id() == bid, "identity changed")
		attempt := exec.Command(b.bin, "-dir", b.dir, "network", "invite", "-file", c.dir+"/C.request", "-id", cid)
		require(attempt.Run() != nil && attempt.ProcessState != nil && attempt.ProcessState.ExitCode() == 1, "ordinary member invitation accepted")
		require(bytes.Equal(read(b.dir+"/network.nri"), roster), "invalid invitation changed roster")
		started := time.Now()
		a.start()
		if upgraded == &b {
			a.api("provide", map[string]any{"Allow": []string{"B"}})
		}
		b.start()
		wait("mixed control and UDP4", func() bool {
			for i, n := range []*node{&a, &b} {
				s := n.state()
				if s == nil || len(s.Peers) != 1 || !s.Peers[0].Control || !strings.HasPrefix(s.Peers[0].Path, "direct/udp4") {
					return false
				}
				require(s.Version == 2 && s.Device == n.name && s.IP == []string{"10.66.0.1", "10.66.0.2"}[i], "wrong IP or roster")
			}
			return true
		})
		wait("authorized exit", func() bool {
			s := b.state()
			return len(s.Exits) == 1 && s.Exits[0].Device == "A" && s.Exits[0].State == "ready"
		})
		elapsed := time.Since(started)
		s := a.state()
		require(!s.WholeNetwork && slices.Equal(s.Allow, []string{"B"}), "authorization changed")
		if previousGrant != nil {
			require(s.Port == 1081 && bytes.Equal(previousGrant, read(a.dir+"/provider.key")), "custom port or grant changed during upgrade")
		}
		peer := upgraded.state().Peers[0]
		if candidateVersion != "3.0.2-dev" {
			expectedSource := "registered"
			if upgraded == &a {
				expectedSource = "inbound"
			}
			require(peer.Negotiation == "legacy" && peer.ProtocolVersion == 1 && len(peer.Capabilities) == 0, "wrong negotiation with legacy core")
			require(peer.ControlSource == expectedSource, "wrong control direction")
		}
		fmt.Printf("connected %s %s negotiation=%s protocol=%d source=%s\n", v, upgraded.name, peer.Negotiation, peer.ProtocolVersion, peer.ControlSource)
		measure(&a, &b)
		// Withdrawal must not cause a direct probe. File traffic must continue
		// over the mesh, independent of this exit.
		a.api("withdraw", nil)
		wait("withdrawn exit", func() bool { return len(b.state().Exits) == 0 })
		count := verified.Load()
		after := b.api("measure", nil).State
		require(after != nil && len(after.Exits) == 0 && verified.Load() == count && !unexpected.Load(), "probe after withdrawal")
		if upgraded == &a && candidateVersion != "3.0.2-dev" {
			// The candidate must be able to re-offer the same recently active port
			// with fresh grants, without asking legacy clients to restart.
			a.api("provide", map[string]any{"Allow": []string{"B"}, "Port": 1081})
			require(!bytes.Equal(previousGrant, read(a.dir+"/provider.key")), "grant reused after withdrawal")
			wait("reopened exit", func() bool {
				s := b.state()
				return len(s.Exits) == 1 && s.Exits[0].State == "ready" && s.Exits[0].Device == "A"
			})
			measure(&a, &b)
			fmt.Println("reopened port=1081 new_grant=true")
			a.api("withdraw", nil)
			wait("withdrawn again", func() bool { return len(b.state().Exits) == 0 })
		}
		a.send(&b)
		b.send(&a)
		if upgraded == &b {
			// Reuse a non-default port across the upgrade. Legacy gVisor can
			// still be holding the just-used default port in TIME_WAIT.
			a.api("provide", map[string]any{"Allow": []string{"B"}, "Port": 1081})
			previousGrant = read(a.dir + "/provider.key")
		}
		b.stop()
		a.stop()
		fmt.Printf("PASS mixed %s upgraded=%s control=B->A identity/IP=stable invite=denied direct=UDP4 exit=verified withdrawal=ok files=2x131077B_SHA256 startup_to_exit=%s\n", v, upgraded.name, elapsed)
		upgraded.bin = "/" + v
	}
}
