package nrp

import (
	"net"
	"norain.local/norain/internal/config"
	"os"
	"path/filepath"
	"testing"
)

func TestSettingsTransaction(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	n, err := Load(filepath.Join(root, "S1"))
	if err != nil {
		t.Fatal(err)
	}
	v := config.Defaults()
	v["policy.blocked_devices"] = []string{"C2"}
	v["network.directory_ttl"] = int64(90)
	if r, e := n.Configure("apply", v, "a", true); e != nil || r["applied"] != false {
		t.Fatal(r, e)
	}
	if _, e := os.Stat(n.settingsPath()); !os.IsNotExist(e) {
		t.Fatal("dry run wrote settings")
	}
	if r, e := n.Configure("apply", v, "a", false); e != nil || r["revision"] != 1 {
		t.Fatal(r, e)
	}
	if r, e := n.Configure("apply", v, "a", false); e != nil || r["replayed"] != true {
		t.Fatal(r, e)
	}
	if _, e := n.Configure("apply", config.Defaults(), "a", false); e == nil || e.Error() != "OPERATION_CONFLICT" {
		t.Fatal("mismatched replay", e)
	}
	busy, err := net.Listen("tcp4", Host+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	conflict := config.Defaults()
	conflict["network.listen_port"] = int64(busy.Addr().(*net.TCPAddr).Port)
	if _, e := n.Configure("apply", conflict, "b", false); e == nil || e.Error() != "LOCAL_CONFLICT" {
		t.Fatal(e)
	}
	state, err := n.readState()
	if err != nil || state.Revision != 1 || state.Current.TTL != 90 {
		t.Fatal(state, err)
	}
	if r, e := n.Configure("rollback", nil, "undo", false); e != nil || r["revision"] != 2 {
		t.Fatal(r, e)
	}
	if r, e := n.Configure("rollback", nil, "undo", false); e != nil || r["replayed"] != true {
		t.Fatal(r, e)
	}
	if _, e := n.Configure("rollback", nil, "undo2", false); e == nil || e.Error() != "NO_ROLLBACK" {
		t.Fatal(e)
	}
	state, err = n.readState()
	if err != nil || state.Current.TTL != 60 {
		t.Fatal(err)
	}
	if _, e := n.Configure("apply", v, "c", false); e != nil {
		t.Fatal(e)
	}
	_, addr := startNode(t, root, "S1")
	c2, _ := startNode(t, root, "C2")
	if _, e := Call(c2, addr, Object{"action": "status"}); e == nil || e.Error() != "POLICY_DENIED" {
		t.Fatal("blocked peer accepted", e)
	}
	if _, e := n.Configure("rollback", nil, "undo3", false); e == nil || e.Error() != "BUSY" {
		t.Fatal(e)
	}
}

func TestConcurrentApply(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	n, err := Load(filepath.Join(root, "S1"))
	if err != nil {
		t.Fatal(err)
	}
	v := config.Defaults()
	v["network.directory_ttl"] = int64(90)
	type attempt struct {
		result Object
		err    error
	}
	results := make(chan attempt, 12)
	for range cap(results) {
		go func() { out, err := n.Configure("apply", v, "same", false); results <- attempt{out, err} }()
	}
	committed := 0
	for range cap(results) {
		a := <-results
		if a.err != nil && a.err.Error() != "BUSY" {
			t.Fatal(a.err)
		}
		if a.result["applied"] == true {
			committed++
		}
	}
	s, err := n.readState()
	if err != nil || committed != 1 || len(s.History) != 1 || s.Revision != 1 {
		t.Fatal(committed, s, err)
	}
	if err = os.WriteFile(n.settingsPath(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = n.Configure("apply", v, "repair", false); err == nil || err.Error() != "INVALID_SETTINGS" {
		t.Fatal("corrupt state silently accepted", err)
	}
}
