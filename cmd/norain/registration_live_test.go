package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

// Exercise the complete up → durable sync → reload path. The two newcomers
// start from different invitations, with no command to bounce either core.
func TestRegistrationSharedLiveReload(t *testing.T) {
	if dir := os.Getenv("NORAIN_TEST_SHARED_NODE"); dir != "" {
		if err := run(t.Context(), []string{"-dir", dir, "up", "-loopback", "-family", "4"}); err != nil {
			t.Fatal(err)
		}
		return
	}
	dirs := []profile{profile(t.TempDir()), profile(t.TempDir()), profile(t.TempDir()), profile(t.TempDir())}
	keys := make([]identity.Keys, len(dirs))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	endpoint := listener.Addr().String()
	must(listener.Close())
	cli := func(i int, args ...string) {
		t.Helper()
		must(run(t.Context(), append([]string{"-dir", string(dirs[i]), "network"}, args...)))
	}
	for i, name := range []string{"A", "B", "C", "D"} {
		if i == 0 {
			cli(i, "create", "-name", name, "-shared", "-addr", endpoint)
		} else {
			cli(i, "request", "-name", name)
		}
		keys[i], err = dirs[i].keys()
		must(err)
	}
	join := func(i, j int) {
		t.Helper()
		cli(i, "invite", "-file", dirs[j].path(keys[j].Device.Name+".request"), "-id", keys[j].Device.ID())
		cli(j, "join", "-file", dirs[i].path("network.nri"), "-id", keys[0].Device.ID())
	}
	join(0, 1)
	join(0, 2)
	join(1, 3)
	left, err := dirs[0].read()
	must(err)
	right, err := dirs[1].read()
	must(err)
	want, err := left.MergeInvitations(right)
	must(err)
	// Each process owns its own stop signal on Windows, just like a real
	// desktop-host. The test binary enters only the loopback branch above.
	for _, p := range dirs {
		var output bytes.Buffer
		node := exec.Command(os.Args[0], "-test.run=^TestRegistrationSharedLiveReload$")
		node.Env = append(os.Environ(), "NORAIN_TEST_SHARED_NODE="+string(p))
		node.Stdout, node.Stderr = &output, &output
		must(node.Start())
		done := make(chan error, 1)
		go func() { done <- node.Wait() }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			stopErr := run(ctx, []string{"-dir", string(p), "stop"})
			select {
			case e := <-done:
				if e != nil || stopErr != nil || t.Failed() {
					t.Errorf("core %s: %v, stop: %v\n%s", p, e, stopErr, output.String())
				}
			case <-time.After(8 * time.Second):
				_ = node.Process.Kill()
				<-done
				t.Error("node did not stop")
			}
		})
	}
	deadline := time.Now().Add(45 * time.Second)
	for {
		ready := 0
		for i, p := range dirs {
			status, e := identity.Read[snapshot](p.path("status.json"))
			if e != nil || status.Version != want.Version || len(status.Peers) != 3 {
				continue
			}
			reachable := 0
			for _, peer := range status.Peers {
				if peer.Path != "" && peer.Path != "unreachable" {
					reachable++
				}
			}
			if reachable != 3 {
				continue
			}
			got, e := p.read()
			must(e)
			mark, e := p.mark()
			must(e)
			if !bytes.Equal(got.Signature, want.Signature) || !mark.matches(got) || mark.Next != nil || mark.Device != keys[i].Device.ID() {
				t.Fatal("live member and durable checkpoint diverged", i)
			}
			ready++
		}
		if ready == len(dirs) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d/%d cores connected after automatic merge", ready, len(dirs))
		}
		time.Sleep(100 * time.Millisecond)
	}
}
