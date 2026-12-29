//go:build linux && systemdguest

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const (
	res      = "/usr/bin/resolvectl"
	tunnel   = "dnsmesh"
	owner    = "/root/Exit"
	member   = "/root/Guest"
	upstream = "192.0.2.2"
	denied   = "blocked.norain-qa.example.org"
)

func prepareResolved() {
	write("/etc/passwd", string(read("/etc/passwd"))+"systemd-resolve:x:992:992:resolver:/:/bin/false\n")
	write("/etc/group", string(read("/etc/group"))+"systemd-resolve:x:992:\n")
	base := strings.TrimSuffix(string(read("/etc/dbus.conf")), "</busconfig>")
	write("/etc/dbus.conf", base+"<policy user=\"systemd-resolve\"><allow own=\"org.freedesktop.resolve1\"/><allow send_destination=\"*\"/></policy></busconfig>")
	write("/etc/systemd/resolved.conf", "[Resolve]\nLLMNR=no\nMulticastDNS=no\nDNSSEC=no\nFallbackDNS=\nCache=no\nReadEtcHosts=no\n")
	write("/etc/systemd/system/systemd-resolved.service", "[Unit]\nDefaultDependencies=no\nAfter=dbus.service\n[Service]\n"+
		"Type=notify\nUser=systemd-resolve\nRuntimeDirectory=systemd/resolve\nAmbientCapabilities=CAP_SETPCAP CAP_NET_RAW CAP_NET_BIND_SERVICE\n"+
		"StandardOutput=tty\nStandardError=tty\nTTYPath=/dev/ttyS0\nExecStart=/lib/systemd/systemd-resolved\n")
	must(os.Symlink("/run/systemd/resolve/stub-resolv.conf", "/etc/resolv.conf"))
}

func ip(args ...string) string { return run("/usr/bin/ip", args...) }
func waitFor(what string, ready func() bool) {
	limit := time.Now().Add(25 * time.Second)
	for !ready() {
		require(time.Now().Before(limit), "timeout waiting for "+what)
		time.Sleep(200 * time.Millisecond)
	}
}

// The only upstream is a fixed DNS responder in another network namespace.
// Nothing from the VM can reach a host or Internet resolver.
func serveFixture() {
	initial, e := os.Stat("/proc/1/ns/net")
	must(e)
	current, e := os.Stat("/proc/self/ns/net")
	must(e)
	require(!os.SameFile(initial, current), "DNS fixture must run in a separate namespace")
	waitFor("veth", func() bool { _, e := net.InterfaceByName("peer"); return e == nil })
	ip("link", "set", "lo", "up")
	ip("link", "set", "peer", "up")
	ip("addr", "add", upstream+"/24", "dev", "peer")
	c, e := net.ListenPacket("udp4", upstream+":53")
	must(e)
	defer c.Close()
	write("/tmp/dns-ready", "yes")
	buf := make([]byte, 4096)
	for {
		n, from, e := c.ReadFrom(buf)
		must(e)
		var req dnsmessage.Message
		if req.Unpack(buf[:n]) != nil || len(req.Questions) != 1 {
			continue
		}
		q := req.Questions[0]
		resp := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true, RecursionDesired: req.RecursionDesired, RecursionAvailable: true}, Questions: req.Questions}
		if q.Type == dnsmessage.TypeA {
			if strings.EqualFold(q.Name.String(), denied+".") {
				write("/tmp/dns-leak", "forwarded")
			}
			resp.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 77}}}}
		}
		packet, e := resp.Pack()
		must(e)
		_, e = c.WriteTo(packet, from)
		must(e)
	}
}

func stub(name string, blocked bool) {
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 1234, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	q, e := query.Pack()
	must(e)
	c, e := net.Dial("udp4", "127.0.0.53:53")
	must(e)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(6 * time.Second)))
	_, e = c.Write(q)
	must(e)
	buf := make([]byte, 4096)
	n, e := c.Read(buf)
	must(e)
	var reply dnsmessage.Message
	must(reply.Unpack(buf[:n]))
	require(reply.Response && reply.ID == query.ID && len(reply.Questions) == 1 && reply.Questions[0] == query.Questions[0], "unexpected stub response")
	if blocked {
		require(reply.RCode == dnsmessage.RCodeNameError && len(reply.Answers) == 0, "REJECT was not NXDOMAIN: "+reply.RCode.String())
		_, e := os.Stat("/tmp/dns-leak")
		require(os.IsNotExist(e), "rejected name sent to upstream")
		return
	}
	require(reply.RCode == dnsmessage.RCodeSuccess && len(reply.Answers) == 1, "stub lookup failed for "+name+": "+reply.RCode.String())
	a, ok := reply.Answers[0].Body.(*dnsmessage.AResource)
	require(ok && a.A == [4]byte{198, 51, 100, 77}, "unexpected DNS answer")
}

func cli(dir string, args ...string) string {
	return run("/norain3", append([]string{"-dir", dir}, args...)...)
}
func launchCore(dir string, tun bool) *exec.Cmd {
	opts := []string{"-dir", dir, "up", "-family", "4", "-loopback"}
	if tun {
		opts = append(opts, "-tun", "-tun-name", tunnel)
	}
	p := exec.Command("/norain3", opts...)
	p.Stderr = os.Stderr
	must(p.Start())
	waitFor("core "+dir, func() bool { _, e := os.Stat(dir + "/status.json"); return e == nil })
	return p
}
func waitExit() {
	waitFor("exit authorization", func() bool {
		var status struct {
			Exits []struct{ Device, State string }
		}
		must(json.Unmarshal([]byte(cli(member, "proxy", "list")), &status))
		return len(status.Exits) == 1 && status.Exits[0].Device == "Exit" && status.Exits[0].State == "ready"
	})
}
func dnsValue(field, dev string) string {
	line := run(res, field, dev)
	_, v, ok := strings.Cut(line, ":")
	require(ok, "unexpected resolvectl reply "+line)
	return strings.TrimSpace(v)
}
func linkDNS(dev, dns, domain string) {
	got, route := dnsValue("dns", dev), dnsValue("domain", dev)
	require(got == dns && route == domain, fmt.Sprintf("%s expected DNS %q domain %q, got %q %q", dev, dns, domain, got, route))
}

func exerciseResolved() {
	fmt.Println("Testing", run("/norain3", "version"), "with", strings.Split(run(res, "--version"), "\n")[0])
	must(unix.InitModule(read("/tun.ko"), ""))
	must(unix.InitModule(read("/veth.ko"), ""))
	remote := exec.Command("/init", "dns-fixture")
	remote.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	remote.Stderr = os.Stderr
	must(remote.Start())
	ip("link", "add", "lan", "type", "veth", "peer", "name", "peer", "netns", strconv.Itoa(remote.Process.Pid))
	ip("link", "set", "lan", "up")
	ip("addr", "add", "192.0.2.1/24", "dev", "lan")
	ip("route", "add", "default", "via", upstream, "dev", "lan")
	waitFor("DNS upstream", func() bool { _, e := os.Stat("/tmp/dns-ready"); return e == nil })
	run(ctl, "start", "systemd-resolved.service")
	fmt.Println("resolved PID", run(ctl, "show", "--value", "-p", "MainPID", "systemd-resolved.service"))
	run(res, "dns", "lan", upstream)
	run(res, "domain", "lan", "~office.example.org")
	run(res, "default-route", "lan", "yes")
	linkDNS("lan", upstream, "~office.example.org")
	stub("before.norain-qa.example.org", false)
	fmt.Println("PASS guest stub 127.0.0.53 via veth to fixture", upstream)
	id := func(dir string) string {
		_, key, ok := strings.Cut(cli(dir, "network", "id"), "id=")
		require(ok && len(key) == 64, "invalid fingerprint")
		return key
	}
	cli(owner, "network", "create", "-name", "Exit", "-addr", "127.0.0.1:43660")
	cli(member, "network", "request", "-name", "Guest")
	cli(owner, "network", "invite", "-id", id(member), "-file", member+"/Guest.request")
	cli(member, "network", "join", "-id", id(owner), "-file", owner+"/network.nri")
	provider := launchCore(owner, false)
	client := launchCore(member, true)
	cli(owner, "proxy", "provide", "-allow", "Guest")
	waitExit()
	original := ip("-4", "rule", "show")
	write("/tmp/policy", "DOMAIN,"+denied+",REJECT\nMATCH,DIRECT\n")
	args := []string{"proxy", "use", "-exit", "Exit", "-iface", "lan", "-mode", "custom", "-family", "4", "-rules", "/tmp/policy"}
	check := func() {
		linkDNS("lan", upstream, "~office.example.org")
		target, e := os.Readlink("/etc/resolv.conf")
		must(e)
		require(target == "/run/systemd/resolve/stub-resolv.conf", "resolver symlink changed")
		require(ip("-4", "rule", "show") == original, "residual policy routes")
	}
	linkDNS(tunnel, "", "")
	run(res, "domain", tunnel, "~prior.example.org")
	manager("system").expectFailure("已有 domain", "/norain3", append([]string{"-dir", member}, args...)...)
	linkDNS(tunnel, "", "~prior.example.org")
	check()
	run(res, "domain", tunnel, "")
	fmt.Println("PASS preexisting link domain refused before overwrite, routes restored")
	cli(member, args...)
	linkDNS(tunnel, "198.18.0.53", "~.")
	stub("direct.norain-qa.example.org", false)
	stub(denied, true)
	fmt.Println("PASS real TUN 198.18.0.53 ~. DIRECT received A 198.51.100.77, REJECT NXDOMAIN never reached upstream")
	cli(member, "proxy", "stop")
	linkDNS(tunnel, "", "")
	check()
	stub("after.norain-qa.example.org", false)
	fmt.Println("PASS normal stop restored DNS, domains, policy routes and original stub lookup")
	cli(member, args...)
	run(res, "dns", tunnel, "192.0.2.99")
	run(res, "domain", tunnel, "~foreign.example.org")
	cli(member, "proxy", "stop")
	linkDNS(tunnel, "192.0.2.99", "~foreign.example.org")
	check()
	fmt.Println("PASS foreign DNS and route domain preserved after stop")
	cli(member, "stop")
	must(client.Wait())
	cli(owner, "stop")
	must(provider.Wait())
	must(remote.Process.Kill())
	_ = remote.Wait()
	fmt.Println("RESOLVED_TEST_OK")
}
