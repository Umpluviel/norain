package nrp

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func startNode(t *testing.T, root, role string) (*Node, Address) {
	t.Helper()
	n, err := Load(filepath.Join(root, role))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan Address, 1)
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, n, 0, func(a Address) { ready <- a }) }()
	select {
	case a := <-ready:
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Error("shutdown timeout")
			}
		})
		return n, a
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(time.Second * 10):
		cancel()
		t.Fatal("startup timeout")
	}
	return nil, Address{}
}

func TestDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "net")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	server, sa := startNode(t, root, "S1")
	client, ca := startNode(t, root, "C1")
	other, oa := startNode(t, root, "C2")
	if err := Serve(context.Background(), client, 0, func(Address) { t.Error("duplicate start") }); err == nil || err.Error() != "BUSY" {
		t.Fatal(err)
	}
	call := func(n *Node, a Address, r Object, code string) Object {
		t.Helper()
		v, err := Call(n, a, r)
		if err != nil && err.Error() != code || err == nil && code != "" {
			t.Fatalf("%v wanted %s, got %v %v", r, code, v, err)
		}
		return v
	}
	call(client, sa, Object{"action": "stop"}, "POLICY_DENIED")
	call(client, sa, Object{"action": "lookup", "target": "C2"}, "TARGET_UNAVAILABLE")
	call(client, sa, Object{"action": "register", "port": oa.Port}, "IDENTITY_MISMATCH")
	call(client, sa, Object{"action": "register", "port": -1}, "INVALID_ARGUMENT")
	for _, n := range []*Node{client, other} {
		a, err := Local(n)
		if err != nil {
			t.Fatal(err)
		}
		call(n, a, Object{"action": "connect", "locator": fmt.Sprintf("S1@%d", sa.Port)}, "")
	}
	v := call(client, ca, Object{"action": "probe", "target": "C2"}, "")
	if v["path"] != "direct" || v["target"] != "C2" {
		t.Fatal(v)
	}
	call(server, sa, Object{"action": "probe", "target": "C1"}, "")
	call(server, ca, Object{"action": "stop"}, "POLICY_DENIED")
	call(client, ca, Object{"action": "stop"}, "")
}
func TestNetworkIsolation(t *testing.T) {
	tmp := t.TempDir()
	for _, name := range []string{"one", "two"} {
		if _, err := Init(filepath.Join(tmp, name)); err != nil {
			t.Fatal(err)
		}
	}
	_, addr := startNode(t, filepath.Join(tmp, "one"), "S1")
	foreign, err := Load(filepath.Join(tmp, "two", "C1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Call(foreign, addr, Object{"action": "status"}); err == nil || err.Error() != "IDENTITY_MISMATCH" {
		t.Fatal("foreign certificate accepted", err)
	}
}
