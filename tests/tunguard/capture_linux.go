//go:build linux && tunguardguest

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	pion "github.com/pion/stun/v4"
	"golang.org/x/sys/unix"
	"norain.local/norain/internal/resourceguard"
)

const (
	target      = "198.51.100.42"
	control     = target + ":40660"
	stun        = target + ":3478"
	client      = "/office"
	consumer    = "/home"
	server      = "/remote"
	exit        = "/exit"
	installHome = "/capture-upgrade"
	installDir  = installHome + "/bin"
	installed   = installDir + "/norain3"
)

func pair(bin, owner, member, name, address string) {
	run := func(dir string, args ...string) string {
		return invoke("", bin, append([]string{"-dir", dir}, args...)...)
	}
	id := func(dir string) string {
		_, key, ok := strings.Cut(run(dir, "network", "id"), "id=")
		require(ok && len(key) == 64, "missing fingerprint")
		return key
	}
	run(owner, "network", "create", "-name", name, "-addr", address)
	run(member, "network", "request", "-name", "Guest")
	run(owner, "network", "invite", "-id", id(member), "-file", member+"/Guest.request")
	run(member, "network", "join", "-id", id(owner), "-file", owner+"/network.nri")
}

func core(dir string, options ...string) *exec.Cmd {
	args := append([]string{"-dir", dir, "up", "-family", "4"}, options...)
	bin := "/norain3"
	if _, err := os.Stat(installed); dir == consumer && err == nil {
		bin = installed
	}
	p := exec.Command(bin, args...)
	p.Stderr = os.Stderr
	if bin == installed {
		p.Stderr = new(bytes.Buffer)
	}
	must(p.Start())
	await(func() bool { _, err := os.Stat(dir + "/status.json"); return err == nil }, "start "+dir)
	return p
}

// The second namespace is connected only to the first. Its sole registered
// control endpoint, STUN and ICE all reside inside the captured CIDR.
func remotePeer() {
	parent, e := os.Stat("/proc/1/ns/net")
	must(e)
	self, e := os.Stat("/proc/self/ns/net")
	must(e)
	require(!os.SameFile(parent, self), "unshare failed")
	await(func() bool { return !absent("remote0") }, "veth peer")
	ip("link", "set", "lo", "up")
	ip("link", "set", "remote0", "up")
	ip("addr", "add", "192.0.2.2/24", "dev", "remote0")
	ip("addr", "add", target+"/32", "dev", "remote0")
	p := core(server, "-stun", stun, "-udp", target+":40661")
	// Keep the STUN service available for the installer probes, then
	// start the ICE timeout only once the new client is about to start.
	for {
		if _, err := os.Stat("/tmp/remote.bin"); err == nil {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	await(func() bool { return strings.Contains(cli(server, "status", "-json"), "direct/udp4") }, "remote ICE")
	id := cli(server, "file", "send", "-to", "Guest", "/tmp/remote.bin")
	must(os.WriteFile("/tmp/ready", []byte(id), 0600))
	await(func() bool { _, e := os.Stat("/tmp/received"); return e == nil }, "remote ACK")
	stop(p, server)
}

// The same unpinned client must work both before and after capture. During
// capture, require the consumer's policy counter to confirm the rejection.
func ordinaryProbe(blocked bool) {
	c, e := net.Dial("udp4", stun)
	must(e)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(2 * time.Second)))
	request := pion.MustBuild(pion.TransactionID, pion.BindingRequest)
	_, e = c.Write(request.Raw)
	must(e)
	buf := make([]byte, 1500)
	n, e := c.Read(buf)
	if blocked {
		require(e != nil, "ordinary UDP escaped capture")
		checkReject()
		fmt.Println("PASS unbound STUN rejected by TUN while test service is up")
		return
	}
	must(e)
	response := &pion.Message{Raw: buf[:n]}
	must(response.Decode())
	require(response.Type == pion.BindingSuccess && response.TransactionID == request.TransactionID, "wrong STUN response")
}
func checkReject() {
	var state struct{ ProxyStats string }
	must(json.Unmarshal([]byte(cli(consumer, "proxy", "list")), &state))
	require(strings.Contains(state.ProxyStats, "拒绝 1 "), "expected one rejected flow: "+state.ProxyStats)
}

// The only member that can originate the TCP control connection is the
// userspace client. An ordinary unbound socket reaches the rejecting TUN.
// A socket pinned to lan reaches the peer via the original default gateway.
func capture() {
	must(unix.InitModule([]byte(read("/veth.ko")), ""))
	_, err := os.Stat("/setup")
	live := err == nil
	bin := "/norain3"
	legacy := "3.0.1"
	if live {
		if _, err := os.Stat("/3.0.0"); err == nil {
			legacy = "3.0.0"
		}
		must(os.Setenv("HOME", installHome))
		invoke("", "/"+legacy, "--yes", "--dir", installDir, "--profile", consumer, "--path=false")
		require(invoke("", installed, "version") == "Norain "+legacy, "unexpected capture baseline")
		bin = installed
	}
	pair(bin, exit, consumer, "Exit", "127.0.0.1:43111")
	pair("/norain3", server, client, "Remote", control)
	remote := exec.Command("/init", "remote")
	remote.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	remote.Stdout, remote.Stderr = os.Stdout, os.Stderr
	must(remote.Start())
	ip("link", "add", "lan", "type", "veth", "peer", "name", "remote0", "netns", strconv.Itoa(remote.Process.Pid))
	ip("link", "set", "lan", "up")
	ip("addr", "add", "192.0.2.1/24", "dev", "lan")
	ip("route", "add", "default", "via", "192.0.2.2", "dev", "lan")
	await(func() bool { _, e := os.Stat(server + "/status.json"); return e == nil }, "remote ready")
	checkPath := func(adapter, src string) {
		r := ip("route", "get", target)
		require(strings.Contains(r, "dev "+adapter+" ") && strings.Contains(r, "src "+src), "unexpected route: "+r)
		fmt.Println("route", strings.Split(r, "\n")[0])
	}
	checkPath("lan", "192.0.2.1")
	ordinaryProbe(false)
	provider := core(exit, "-loopback")
	tunnel := core(consumer, "-loopback", "-tun", "-tun-name", "home0")
	cli(exit, "proxy", "provide", "-allow", "Guest")
	await(func() bool {
		var status struct {
			Exits []struct{ Device, State string }
		}
		must(json.Unmarshal([]byte(cli(consumer, "proxy", "list")), &status))
		return len(status.Exits) == 1 && status.Exits[0].Device == "Exit" && status.Exits[0].State == "ready"
	}, "authorized exit")
	baseline := ip("-4", "rule", "show")
	must(os.WriteFile("/tmp/rules", []byte("MATCH,REJECT\n"), 0600))
	invoke("", bin, "-dir", consumer, "proxy", "use", "-exit", "Exit", "-iface", "lan", "-mode", "custom", "-rules", "/tmp/rules", "-capture", "198.51.100.0/24")
	must(os.Remove("/tmp/rules"))
	if live {
		migrateCapture(tunnel, legacy)
	}
	checkPolicy("custom")
	checkCaptureRange(false)
	d, e := resourceguard.CaptureInterface()
	must(e)
	require(d != nil && d.Name == "lan", "capture interface missing")
	checkPath("home0", "10.66.0.2")
	require(strings.Contains(ip("route", "get", target, "oif", "lan"), "dev lan "), "bound route did not bypass capture")
	ordinaryProbe(true)
	payload := bytes.Repeat([]byte("independent network\n"), 16384)
	must(os.WriteFile("/tmp/remote.bin", payload, 0600))
	side := core(client, "-udp", "192.0.2.1:40661")
	await(func() bool {
		var status struct {
			System bool
			IP     string
			Peers  []struct {
				Name, Path string
				Control    bool
				STUN       []string
			}
		}
		must(json.Unmarshal([]byte(cli(client, "proxy", "list")), &status))
		require(!status.System && status.IP == "10.66.0.2", "wrong userspace profile")
		if len(status.Peers) != 1 {
			return false
		}
		p := status.Peers[0]
		return p.Control && p.Name == "Remote" && strings.HasPrefix(p.Path, "direct/udp4") && slices.Equal(p.STUN, []string{stun})
	}, "userspace control + ICE + STUN under capture")
	await(func() bool { _, e := os.Stat("/tmp/ready"); return e == nil }, "remote send")
	id := read("/tmp/ready")
	require(id != "" && !strings.Contains(id, "/"), "invalid transfer ID")
	await(func() bool { return strings.Contains(cli(client, "file", "list"), id) }, "file offer")
	cli(client, "file", "accept", id, "/tmp")
	path := "/tmp/Norain-" + id + "/remote.bin"
	await(func() bool { _, e := os.Stat(path); return e == nil }, "captured CIDR transfer")
	sum := sha256.Sum256(payload)
	require(sha256.Sum256([]byte(read(path))) == sum, "corrupt file")
	checkPath("home0", "10.66.0.2")
	checkReject()
	fmt.Printf("PASS userspace control=%s STUN=%s ICE=direct/udp4 file=%dB SHA256=%x under TUN REJECT\n", control, stun, len(payload), sum)
	stop(side, client)
	cli(consumer, "proxy", "stop")
	d, e = resourceguard.CaptureInterface()
	must(e)
	require(d == nil && baseline == ip("-4", "rule", "show"), "capture lease or rules left behind")
	checkPath("lan", "192.0.2.1")
	ordinaryProbe(false)
	require(read("/etc/resolv.conf") == "nameserver 127.0.0.53\n", "resolver changed")
	must(os.WriteFile("/tmp/received", nil, 0600))
	if live {
		invoke("", installed, "stop")
		await(func() bool { return absent("home0") }, "upgraded TUN release")
	} else {
		stop(tunnel, consumer)
	}
	stop(provider, exit)
	must(remote.Wait())
	fmt.Println("PASS cross-network capture, policy rules and lease released, DNS unchanged")
}
