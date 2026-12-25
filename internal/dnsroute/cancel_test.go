package dnsroute

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestCancellationStopsGroup(t *testing.T) {
	started := make(chan struct{}, 1)
	silent := udpFixture(t, func([]byte) []byte {
		select {
		case started <- struct{}{}:
		default:
		}
		return nil
	})
	var backup atomic.Int32
	second := udpFixture(t, func(q []byte) []byte { backup.Add(1); return reply(q) })
	r, err := Parse([]string{". " + silent, ". " + second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := r.LookupNetIP(ctx, "ip4", "example.test"); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second * 3):
		t.Fatal("missing first request")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || backup.Load() != 0 {
			t.Fatalf("cancellation retried: %v", err)
		}
	case <-time.After(time.Second * 3):
		t.Fatal("lookup did not stop")
	}
}
