package app

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/transfer"
)

func TestTransferStatusSources(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := nrp.Init(root); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "C1")
	args := []string{"transfer", "status", "--home", home}
	check := func(live bool) []any {
		t.Helper()
		opts := args
		source := "persisted"
		if live {
			opts = append(opts, "--live")
			source = "live"
		}
		out := run(t, "C1", 0, opts...)
		tasks, ok := out["tasks"].([]any)
		if !ok || out["source"] != source || out["network_io"] != live || out["home"] != home {
			t.Fatalf("unexpected response %+v", out)
		}
		return tasks
	}
	if len(check(false)) != 0 {
		t.Fatal("initial list not empty")
	}
	offline := run(t, "C1", 4, append(args, "--live")...)
	if offline["error"] != "NOT_RUNNING" || offline["tasks"] != nil {
		t.Fatalf("unexpected offline fallback: %+v", offline)
	}
	c17Node(t, home, nrp.TCPPolicy{})
	if len(check(true)) != 0 {
		t.Fatal("live list not empty")
	}
	st := transfer.TaskState{ID: "test-list", Direction: "send", Status: "paused"}
	if err := transfer.UpsertTask(home, st); err != nil {
		t.Fatal(err)
	}
	snapshot, live := check(false), check(true)
	if len(live) != 1 || !reflect.DeepEqual(snapshot, live) {
		t.Fatal("live and persisted paused task differ")
	}
	single := run(t, "C1", 0, "transfer", "query", st.ID, "--home", home)
	if !reflect.DeepEqual(live[0], single["task"]) {
		t.Fatal("live list and single task differ")
	}
	// Simulate a worker that exited without persisting its final state.
	for _, tc := range []struct{ saved, observed string }{{"running", "failed"}, {"committing", "unknown"}} {
		st.Status = tc.saved
		if err := transfer.UpsertTask(home, st); err != nil {
			t.Fatal(err)
		}
		live = check(true)
		task := live[0].(map[string]any)
		if task["status"] != tc.observed || task["error"] != "PERSIST_FAILED" {
			t.Fatalf("stale %s returned %+v", tc.saved, task)
		}
		if tc.saved == "running" {
			single = run(t, "C1", 0, "transfer", "query", st.ID, "--home", home)
			if !reflect.DeepEqual(task, single["task"]) {
				t.Fatal("persistence failure differs between live list and query")
			}
		}
		if saved := check(false)[0].(map[string]any); saved["status"] != tc.saved || saved["error"] != nil {
			t.Fatal("live status changed persisted snapshot")
		}
	}
	if denied := run(t, "S1", 4, append(args, "--live")...); denied["error"] != "IDENTITY_MISMATCH" {
		t.Fatal(denied)
	}
}

func TestTransferStatusNoImplicitDial(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := nrp.Init(root); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "C1")
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(nrp.Host)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pointTo := func(host string) {
		t.Helper()
		if err := nrp.Save(filepath.Join(home, "runtime.json"), nrp.Address{Device: "C1", Host: host, Port: ln.Addr().(*net.TCPAddr).Port}); err != nil {
			t.Fatal(err)
		}
	}
	pointTo(nrp.Host)
	args := []string{"transfer", "status", "--home", home}
	plain := run(t, "C1", 0, args...)
	preview := run(t, "C1", 0, append(args, "--live", "--dry-run")...)
	if plain["network_io"] != false || preview["network_io"] != false || preview["applied"] != false || preview["tasks"] != nil || preview["source"] != "live" {
		t.Fatalf("unexpected preview %+v", preview)
	}
	if err := ln.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := ln.AcceptTCP(); err == nil {
		conn.Close()
		t.Fatal("unexpected loopback connection")
	} else if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
	for _, host := range []string{"192.0.2.1", "unroutable.invalid", "fe80::1"} {
		pointTo(host)
		// Check the destination guard directly before exercising the CLI.
		if _, _, err := loopbackStatusNode("C1", home); err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatal("non-loopback address accepted")
		}
		if out := run(t, "C1", 3, append(args, "--live")...); out["error"] != "POLICY_DENIED" {
			t.Fatal(out)
		}
	}
	for _, words := range [][]string{{"transfer", "status", "--live", "--live"}, {"transfer", "query", "test", "--live"}, {"monitor", "status", "--live"}} {
		if out := run(t, "C1", 2, append(words, "--home", home)...); out["error"] != "INVALID_ARGUMENT" {
			t.Fatal(out)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "modules.json"), []byte(`{"transfer":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, opts := range [][]string{args, append(args, "--live")} {
		if out := run(t, "C1", 5, opts...); out["error"] != "MODULE_DISABLED" {
			t.Fatal(out)
		}
	}
}
