package app

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"norain.local/norain/internal/nrp"
	"strings"
	"testing"
	"time"
)

func TestManagedDelegation(t *testing.T) { runManagedNetwork(t, verifyManagedDelegation) }

func verifyManagedDelegation(t *testing.T, owner, desk, manager *nrp.Node, addr nrp.Address, target string) {
	call := func(n *nrp.Node, args ...string) (Result, error) {
		role := "C1"
		if n.IsServer() {
			role = "S1"
		}
		return Execute(role, append(args, "--home", n.Home))
	}
	ok := func(n *nrp.Node, args ...string) Result {
		t.Helper()
		r, e := call(n, args...)
		if e != nil {
			t.Fatalf("%s %v: %v", n.Device, args, e)
		}
		return r
	}
	reject := func(n *nrp.Node, args ...string) {
		t.Helper()
		if _, e := call(n, args...); e == nil {
			t.Fatal("unexpected success", args)
		}
	}
	request := func(n *nrp.Node, scope, ttl string) string {
		t.Helper()
		return ok(n, "client", "hub", "request", scope, "--ttl", ttl)["grant"].(nrp.Object)["id"].(string)
	}
	grant := func(scope, ttl string) string {
		t.Helper()
		id := request(manager, scope, ttl)
		ok(owner, "client", "approve", id)
		return id
	}
	status := func(n *nrp.Node, id string) nrp.Object {
		t.Helper()
		for _, row := range ok(n, "network", "permissions", "hub")["grants"].([]any) {
			g := row.(nrp.Object)
			if g["actor"] != n.Device {
				t.Fatal("another applicant visible")
			}
			if g["id"] == id {
				return g
			}
		}
		t.Fatal("missing grant")
		return nil
	}
	checkStatus := func(n *nrp.Node, id, state string) {
		t.Helper()
		if g := status(n, id); g["status"] != state {
			t.Fatal("unexpected status", g["status"], state)
		}
	}
	manage := func(args ...string) Result {
		t.Helper()
		return ok(manager, append([]string{"network", "manage", "hub"}, args...)...)
	}
	deny := func(args ...string) {
		t.Helper()
		reject(manager, append([]string{"network", "manage", "hub"}, args...)...)
	}
	deny("members")
	deny("tcp")
	m := request(manager, "manage_members", "120")
	checkStatus(manager, m, "pending")
	deny("members")
	ok(owner, "client", "approve", m)
	checkStatus(manager, m, "approved")
	ok(owner, "network", "annotate", "desk", "--note", "私人备注", "--fingerprint", desk.Fingerprint, "--yes")
	rows := manage("members")["members"].([]any)
	b, _ := json.Marshal(rows)
	if len(rows) != 1 || strings.Contains(string(b), "私人备注") || rows[0].(nrp.Object)["device"] != "desk" {
		t.Fatal("metadata leaked")
	}
	deny("members", "remove", "hub", "--fingerprint", owner.Fingerprint, "--yes")
	deny("members", "remove", manager.Device, "--fingerprint", manager.Fingerprint, "--yes")
	deny("members", "rename", "desk", "--name", "更名", "--fingerprint", strings.Repeat("0", 64), "--yes")
	args := []string{"members", "rename", "desk", "--name", "更名", "--fingerprint", desk.Fingerprint}
	deny(args...)
	if manage(append(args, "--dry-run")...)["applied"] != false {
		t.Fatal("preview applied")
	}
	if manage("members")["members"].([]any)[0].(nrp.Object)["display_name"] != "desk" {
		t.Fatal("preview mutated roster")
	}
	if manage(append(args, "--yes")...)["applied"] != true {
		t.Fatal("rename failed")
	}
	list, e := owner.Members()
	if e != nil || list[0].Note != "私人备注" || list[0].DisplayName != "更名" {
		t.Fatal("owner-only note changed")
	}
	deny("tcp")
	if _, e := nrp.Call(manager, addr, nrp.Object{"action": "file_write_check"}); e == nil || e.Error() != "GRANT_REQUIRED" {
		t.Fatal("implicit file grant")
	}
	fileID := request(desk, "file_write", "60")
	udp := request(desk, "udp_connect", "60")
	tcp := request(desk, "tcp_connect", "600")
	self := request(manager, "tcp_connect", "60")
	parent := grant("manage_tcp", "120")
	protected := request(desk, "manage_speedtest", "120")
	ok(owner, "client", "approve", protected)
	deny("members", "remove", "desk", "--fingerprint", desk.Fingerprint, "--yes")
	ok(owner, "client", "revoke", protected)
	for _, id := range []string{fileID, udp, m, self} {
		deny("tcp", "approve", id, "--yes")
	}
	deny("udp", "approve", udp, "--yes")
	if _, e := nrp.Call(manager, addr, nrp.Object{"action": "grant_approve", "id": fileID}); e == nil {
		t.Fatal("private grant approved")
	}
	tcpRows := manage("tcp")["grants"].([]any)
	if len(tcpRows) != 1 || tcpRows[0].(nrp.Object)["id"] != tcp {
		t.Fatal("wrong delegated queue")
	}
	manage("tcp", "approve", tcp, "--dry-run")
	checkStatus(desk, tcp, "pending")
	manage("tcp", "approve", tcp, "--yes")
	checkStatus(desk, tcp, "approved")
	if status(desk, tcp)["expires_at"] != status(manager, parent)["expires_at"] {
		t.Fatal("child not capped")
	}
	open := func() net.Conn {
		t.Helper()
		c, e := nrp.DialTCP(t.Context(), desk, addr, target)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, e = c.Write([]byte("test")); e != nil {
			t.Fatal(e)
		}
		var buf [4]byte
		if _, e = io.ReadFull(c, buf[:]); e != nil || string(buf[:]) != "test" {
			t.Fatal("echo", e)
		}
		return c
	}
	closed := func(c net.Conn) {
		t.Helper()
		defer c.Close()
		_, e := c.Read(make([]byte, 1))
		var ne net.Error
		if e == nil || errors.As(e, &ne) && ne.Timeout() {
			t.Fatal("authorized session not closed", e)
		}
	}
	c := open()
	ok(owner, "client", "revoke", parent)
	closed(c)
	checkStatus(desk, tcp, "revoked")
	checkStatus(manager, parent, "revoked")
	deny("tcp")
	grant("manage_tcp", "120")
	no := request(desk, "tcp_connect", "60")
	manage("tcp", "deny", no, "--yes")
	checkStatus(desk, no, "denied")
	deny("tcp", "approve", no, "--yes")
	yes := request(desk, "tcp_connect", "60")
	manage("tcp", "approve", yes, "--yes")
	c = open()
	manage("tcp", "revoke", yes, "--yes")
	closed(c)
	checkStatus(desk, yes, "revoked")
	for i := 0; i < 12; i++ {
		request(desk, "file_read", "60")
	}
	checkStatus(desk, fileID, "pending")
	if len(ok(owner, "client", "requests")["grants"].([]any)) < 20 {
		t.Fatal("incomplete history")
	}
	temporary := grant("manage_udp", "3")
	manage("udp", "approve", udp, "--yes")
	time.Sleep(3100 * time.Millisecond)
	deny("udp")
	checkStatus(manager, temporary, "expired")
	checkStatus(desk, udp, "expired")
	t.Log("scoped access, own-only history, private notes, expiry, denial, parent and service revocation, active stream shutdown verified")
	orphan := request(desk, "tcp_connect", "60")
	manage("tcp", "approve", orphan, "--yes")
	c = open()
	ok(owner, "network", "remove", manager.Device, "--fingerprint", manager.Fingerprint, "--yes")
	closed(c)
	checkStatus(desk, orphan, "revoked")
	deny("members")
	t.Log("removal invalidated manager and closed delegated TCP connection")
}
