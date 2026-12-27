package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
)

func TestManagedMembership(t *testing.T) { runManagedNetwork(t, nil) }

type managedCheck func(t *testing.T, owner, desk, laptop *nrp.Node, addr nrp.Address, target string)

func runManagedNetwork(t *testing.T, check managedCheck) {
	base := t.TempDir()
	home := filepath.Join(base, "建网")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cli := func(args ...string) Result {
		t.Helper()
		r, e := Execute("S1", append(args, "--home", home))
		must(e)
		return r
	}
	reject := func(args ...string) {
		t.Helper()
		if _, e := Execute("S1", append(args, "--home", home)); e == nil {
			t.Fatal("unexpected mutation", args[1])
		}
	}
	cli("network", "create", "hub", "--yes")
	owner, e := nrp.Load(home)
	must(e)
	origin, e := net.Listen("tcp4", "127.0.0.1:0")
	must(e)
	defer origin.Close()
	go func() {
		for {
			c, e := origin.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	target := origin.Addr().String()
	start := func(n *nrp.Node) (nrp.Address, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		ready, done := make(chan nrp.Address, 1), make(chan error, 1)
		var o nrp.ServiceOptions
		if n.IsServer() {
			o.EnableQUIC = true
			o.TCPExit = nrp.TCPPolicy{Allow: map[string][]string{"desk": {target}}}
		}
		go func() { done <- nrp.ServeHostWithOptions(ctx, n, nrp.Host, 0, func(a nrp.Address) { ready <- a }, o) }()
		stop := func() {
			if ctx.Err() == nil {
				cancel()
				must(<-done)
			}
		}
		t.Cleanup(stop)
		select {
		case a := <-ready:
			return a, stop
		case e := <-done:
			cancel()
			t.Fatal(e)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("start")
		}
		panic("unreachable")
	}
	addr, stopHub := start(owner)
	locator := fmt.Sprintf("hub@127.0.0.1:%d", addr.Port)
	join := func(device string, rejoin bool) *nrp.Node {
		t.Helper()
		dir := filepath.Join(base, nrp.ID())
		path := dir + ".nri"
		ready := make(chan struct{})
		done := make(chan error, 1)
		issue := nrp.Invite
		if rejoin {
			issue = nrp.Reinvite
		}
		go func() {
			_, e := issue(t.Context(), owner, device, "127.0.0.1:0", locator, time.Minute, func(b []byte) error {
				if e := os.WriteFile(path, b, 0600); e != nil {
					return e
				}
				close(ready)
				return nil
			})
			done <- e
		}()
		select {
		case <-ready:
		case e := <-done:
			t.Fatal(e)
		case <-time.After(5 * time.Second):
			t.Fatal("invite")
		}
		_, e := nrp.JoinNetwork(t.Context(), dir, path, false)
		must(e)
		must(<-done)
		n, e := nrp.Load(dir)
		must(e)
		return n
	}
	a := join("desk", false)
	b := join("laptop", false)
	startClient := func(n *nrp.Node) (nrp.Address, func()) {
		t.Helper()
		out, stop := start(n)
		for end := time.Now().Add(5 * time.Second); ; {
			if _, e := nrp.ResolveTCPExit(n, "hub"); e == nil {
				break
			}
			if time.Now().After(end) {
				t.Fatal("automatic registration", n.Device)
			}
			time.Sleep(10 * time.Millisecond)
		}
		return out, stop
	}
	_, stopA := startClient(a)
	stopA()
	aAddr, _ := startClient(a)
	bAddr, _ := startClient(b)
	list := cli("network", "members", "--live")
	if len(list["members"].([]nrp.IssuedDevice)) != 3 || len(list["registered"].([]any)) != 2 {
		t.Fatal("duplicate registration")
	}
	if _, err := Execute("C1", []string{"network", "members", "--home", a.Home}); err == nil {
		t.Fatal("non-owner read roster")
	}
	t.Log("two independent identities, client restart registered original ID without duplication")
	if check != nil {
		check(t, owner, a, b, addr, target)
		return
	}
	status := nrp.Object{"action": "status"}
	_, e = nrp.Call(a, bAddr, status)
	must(e)
	_, e = nrp.CallViaRelay(a, addr, b.Device, status)
	must(e)
	_, e = nrp.Call(b, aAddr, status)
	must(e)
	reject("network", "remove", "hub", "--fingerprint", owner.Fingerprint, "--yes")
	reject("network", "remove", "desk", "--yes")
	reject("network", "remove", "desk", "--fingerprint", strings.Repeat("0", 64), "--yes")
	reject("network", "annotate", "desk", "--note", "bad\nline", "--dry-run")
	reject("network", "annotate", "desk", "--note", strings.Repeat("长", 129), "--dry-run")
	reject("network", "annotate", "desk", "--clear-note", "--note", "bad", "--dry-run")
	rosterPath := filepath.Join(home, "authority", "ca.json")
	before, e := os.ReadFile(rosterPath)
	must(e)
	preview := cli("network", "annotate", "desk", "--name", "观测电脑", "--note", "值班设备", "--dry-run")
	after, e := os.ReadFile(rosterPath)
	must(e)
	if !bytes.Equal(before, after) || preview["applied"] != false || preview["fingerprint"] != a.Fingerprint {
		t.Fatal("unsafe preview")
	}
	cli("network", "annotate", "desk", "--name", "观测电脑", "--note", "值班设备", "--fingerprint", a.Fingerprint, "--yes")
	grant := func(dst nrp.Address, who *nrp.Node, action string) {
		t.Helper()
		pending, e := nrp.Call(a, dst, nrp.Object{"action": "grant_submit", "ttl_seconds": 120, "grant_action": action})
		must(e)
		_, e = nrp.Call(who, dst, nrp.Object{"action": "grant_approve", "id": pending["grant"].(nrp.Object)["id"]})
		must(e)
	}
	grant(addr, owner, "tcp_connect")
	grant(bAddr, b, "file_write")
	_, e = nrp.Call(a, bAddr, nrp.Object{"action": "file_write_check"})
	must(e)
	tcp, e := nrp.DialTCP(t.Context(), a, addr, target)
	must(e)
	defer tcp.Close()
	quic, e := nrp.DialQUIC(t.Context(), a, addr, target)
	must(e)
	defer quic.Close()
	for _, c := range []net.Conn{tcp, quic} {
		must(c.SetDeadline(time.Now().Add(6 * time.Second)))
		_, e = c.Write([]byte("sample"))
		must(e)
		buf := make([]byte, 6)
		_, e = io.ReadFull(c, buf)
		must(e)
		if string(buf) != "sample" {
			t.Fatal("echo")
		}
	}
	remove := cli("network", "remove", "desk", "--dry-run")
	if remove["applied"] != false || remove["fingerprint"] != a.Fingerprint {
		t.Fatal("removal preview")
	}
	cli("network", "remove", "desk", "--fingerprint", a.Fingerprint, "--yes")
	if _, err := nrp.Call(a, addr, status); err == nil {
		t.Fatal("old certificate accepted by hub")
	}
	if _, err := nrp.Call(a, bAddr, status); err == nil {
		t.Fatal("removed peer accepted on direct stream")
	}
	if _, err := nrp.Call(b, aAddr, status); err == nil {
		t.Fatal("connected to removed peer")
	}
	if _, err := nrp.CallViaRelay(a, addr, b.Device, status); err == nil {
		t.Fatal("relay bypass")
	}
	if n := len(cli("network", "members", "--live")["registered"].([]any)); n != 1 {
		t.Fatal("stale locator", n)
	}
	for _, c := range []net.Conn{tcp, quic} {
		var buf [1]byte
		_, e := c.Read(buf[:])
		var ne net.Error
		if e == nil || errors.As(e, &ne) && ne.Timeout() {
			t.Fatal("existing exit not stopped", e)
		}
	}
	t.Log("removed member denied by hub, direct peer and relay; in-flight TCP and QUIC closed")
	if _, e = nrp.RotateKey(filepath.Join(home, "authority"), a.Home, nil, 30, false); e == nil {
		t.Fatal("rotated retired device")
	}
	if _, e = nrp.IssueDeviceWithRole(filepath.Join(home, "authority"), filepath.Join(base, "again"), "Desk", "client", nil, 30); e == nil {
		t.Fatal("retired name reused")
	}
	r := cli("network", "reinvite", "desk", "--listen", "127.0.0.1:39102", "--endpoint", locator, "--out", filepath.Join(base, "preview"), "--dry-run")
	next := join("desk", true)
	if next.Device == a.Device || next.Fingerprint == a.Fingerprint || r["device"] != next.Device {
		t.Fatal("did not rotate identity")
	}
	if _, e = owner.NextMemberID("desk"); e == nil {
		t.Fatal("retired identity replaced twice")
	}
	startClient(next)
	if _, e = nrp.Call(next, bAddr, nrp.Object{"action": "file_write_check"}); e == nil || e.Error() != "GRANT_REQUIRED" {
		t.Fatal("old grant inherited", e)
	}
	_, e = nrp.Call(next, bAddr, status)
	must(e)
	if c, e := nrp.DialTCP(t.Context(), next, addr, target); e == nil {
		c.Close()
		t.Fatal("inherited exit")
	}
	stopHub()
	if _, e = nrp.Call(next, bAddr, status); e == nil {
		t.Fatal("unknown status accepted while coordinator unavailable")
	}
	owner, e = nrp.Load(home)
	must(e)
	addr, _ = start(owner)
	if _, e = nrp.Call(a, addr, status); e == nil {
		t.Fatal("removal lost after hub restart")
	}
	_, e = nrp.Call(next, addr, status)
	must(e)
	found := false
	for _, d := range cli("network", "members")["members"].([]nrp.IssuedDevice) {
		if d.Device == next.Device && d.DisplayName == "观测电脑" && d.Note == "值班设备" && d.Replaces == a.Device && d.RemovedAt == nil {
			found = true
		}
	}
	if !found {
		t.Fatal("labels not preserved")
	}
	t.Log("rejoined with new identity, prior permissions absent, display name and note persisted across hub restart")
}
