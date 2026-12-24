package sdkrt

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"norain.local/norain/internal/proto"
	"norain.local/norain/sdk"
)

func TestS13ConcurrentChannelIDs(t *testing.T) {
	adapter := NewExternalPluginAdapter(sdk.Manifest{Name: "channels"}, PluginPolicy{})
	defer adapter.Stop()
	ctx := t.Context()
	channels := make([]sdk.Channel, 16)
	peers := make([]net.Conn, len(channels))
	seen := make(map[sdk.ID]bool)
	for i := range channels {
		ch, rw, err := adapter.OpenStream(ctx, sdk.Session{ID: "test"}, sdk.Grant{Action: "stream"})
		if err != nil {
			t.Fatal(err)
		}
		defer rw.Close()
		if seen[ch.ID] {
			t.Fatalf("duplicate open channel %s", ch.ID)
		}
		seen[ch.ID] = true
		channels[i], peers[i] = ch, rw.(net.Conn)
	}
	for i, ch := range channels {
		peer := peers[i]
		if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		sent := make(chan error, 1)
		go func() { sent <- adapter.Send(ctx, ch, []byte{byte(i)}) }()
		var buf [1]byte
		if _, err := io.ReadFull(peer, buf[:]); err != nil || buf[0] != byte(i) {
			t.Fatalf("misrouted channel %s: %v, %v", ch.ID, buf, err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		if err := adapter.Close(ctx, ch.ID); err != nil || adapter.Metrics().Active != len(channels)-i-1 {
			t.Fatalf("close %s: %v, metrics=%v", ch.ID, err, adapter.Metrics())
		}
	}
}

func TestRegistryAndG13Isolation(t *testing.T) {
	reg := NewRegistry()
	for _, p := range proto.SupportedProtocols {
		if err := reg.Register(NewStandardAdapter(p)); err != nil {
			t.Fatalf("register %s failed: %v", p, err)
		}
	}
	if len(reg.List()) != 4 {
		t.Fatalf("expected 4 adapters, got %d", len(reg.List()))
	}

	// Enable/disable/remove without modifying core
	if err := reg.SetEnabled("http", false); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Get("http"); err == nil {
		t.Fatal("disabled adapter still returned")
	}
	if err := reg.Remove("http"); err != nil {
		t.Fatal(err)
	}

	// G13: Unisolated external plugin MUST be rejected
	ext := sdk.Manifest{
		Name:      "third-party-x",
		Version:   "1.0.0",
		SDK:       1,
		Roles:     []string{"client"},
		Platforms: []string{"windows", "linux"},
		Security:  "TLS1.3",
	}
	if err := reg.LoadExternalPlugin(ext, PluginPolicy{Isolated: false}); err == nil || err.Error() != "ISOLATION_REQUIRED" {
		t.Fatalf("expected ISOLATION_REQUIRED, got %v", err)
	}
	// G13: Plugin requesting core_keys MUST be rejected
	extKeys := ext
	extKeys.Permissions = []string{"core_keys"}
	if err := reg.LoadExternalPlugin(extKeys, PluginPolicy{Isolated: true}); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for core_keys, got %v", err)
	}
	// Properly isolated plugin passes validation and is registered in the runtime registry
	if err := reg.LoadExternalPlugin(ext, PluginPolicy{Isolated: true, Timeout: 200 * time.Millisecond, MaxRestarts: 2}); err != nil {
		t.Fatalf("valid isolated plugin rejected: %v", err)
	}
	extAdapter, err := reg.Get(ext.Name)
	if err != nil {
		t.Fatalf("expected Get(%q) to succeed after LoadExternalPlugin, got %v", ext.Name, err)
	}
	if extAdapter.Describe().Name != ext.Name {
		t.Fatalf("unexpected manifest name: %q", extAdapter.Describe().Name)
	}
	if err := extAdapter.Health(context.Background()); err != nil {
		t.Fatalf("expected healthy external adapter, got %v", err)
	}
	sess, err := extAdapter.Connect(context.Background(), sdk.Device{ID: "d1", Network: "n1", Addresses: []string{"127.0.0.1:9000"}})
	if err != nil || sess.Target != "d1" {
		t.Fatalf("external adapter Connect failed: sess=%+v err=%v", sess, err)
	}
	ch, rw, err := extAdapter.OpenStream(context.Background(), sess, sdk.Grant{Action: "stream"})
	if err != nil {
		t.Fatalf("external adapter OpenStream failed: %v", err)
	}
	_ = rw.Close()
	_ = extAdapter.Close(context.Background(), ch.ID)

	// G13: Timeout & restart cap must cancel/terminate the worker cleanly
	workerExited := make(chan struct{})
	err = reg.RunWithGuard(ext.Name, 30*time.Millisecond, 2, func(ctx context.Context) error {
		<-ctx.Done()
		close(workerExited)
		return ctx.Err()
	})
	if err == nil || err.Error() != "ADAPTER_TIMEOUT" {
		t.Fatalf("expected ADAPTER_TIMEOUT, got %v", err)
	}
	select {
	case <-workerExited:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("worker was not terminated on timeout")
	}

	// Removing external plugin cleanly stops and unloads it
	if err := reg.Remove(ext.Name); err != nil {
		t.Fatalf("Remove(%q) failed: %v", ext.Name, err)
	}
	if _, err := reg.Get(ext.Name); err == nil || err.Error() != "UNSUPPORTED" {
		t.Fatalf("expected UNSUPPORTED after Remove, got %v", err)
	}
	if err := extAdapter.Health(context.Background()); err == nil || err.Error() != "PLUGIN_STOPPED" {
		t.Fatalf("expected PLUGIN_STOPPED after Remove, got %v", err)
	}

	// G13: Timeout & restart cap on standalone guard key
	err = reg.RunWithGuard("flaky", 30*time.Millisecond, 2, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err == nil || err.Error() != "ADAPTER_TIMEOUT" {
		t.Fatalf("expected ADAPTER_TIMEOUT, got %v", err)
	}
	_ = reg.RunWithGuard("flaky", 30*time.Millisecond, 2, func(ctx context.Context) error {
		return errors.New("crash")
	})
	if err := reg.RunWithGuard("flaky", 30*time.Millisecond, 2, func(ctx context.Context) error { return nil }); err == nil || err.Error() != "RESTART_LIMIT_EXCEEDED" {
		t.Fatalf("expected RESTART_LIMIT_EXCEEDED, got %v", err)
	}
}
