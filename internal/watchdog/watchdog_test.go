package watchdog

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestE04CallbackFailureDoesNotMutateState(t *testing.T) {
	// Reserve an ephemeral port and close it immediately so initial probes fail.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	var blockCalls atomic.Int32
	var unblockCalls atomic.Int32
	allowBlock := make(chan struct{})
	allowUnblock := make(chan struct{})
	blockFailedTwice := make(chan struct{})
	unblockFailedTwice := make(chan struct{})

	mon, err := NewDeadmanMonitor(DeadmanOptions{
		Target:      addr,
		Interval:    15 * time.Millisecond,
		GraceWindow: 20 * time.Millisecond,
		AutoRecover: true,
		OnBlock: func(reason string) error {
			n := blockCalls.Add(1)
			select {
			case <-allowBlock:
				return nil
			default:
				if n == 2 {
					close(blockFailedTwice)
				}
				return errors.New("IPTABLES_FAILED")
			}
		},
		OnUnblock: func(reason string) error {
			n := unblockCalls.Add(1)
			select {
			case <-allowUnblock:
				return nil
			default:
				if n == 2 {
					close(unblockFailedTwice)
				}
				return errors.New("UNBLOCK_FAILED")
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- mon.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Wait for OnBlock to be attempted and fail twice.
	select {
	case <-blockFailedTwice:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for failed OnBlock attempts; state=%+v calls=%d", mon.State(), blockCalls.Load())
	}

	// Give the goroutine a moment to record the failure.
	time.Sleep(10 * time.Millisecond)
	st := mon.State()
	if st.Blocked || st.State != "monitoring" || st.Transitions != 0 {
		t.Fatalf("failed OnBlock must not mark node as blocked: %+v", st)
	}
	if st.FailedActions == 0 || st.LastError != "IPTABLES_FAILED" {
		t.Fatalf("expected recorded OnBlock failure, got %+v", st)
	}

	// Now allow OnBlock to succeed and verify transition to blocked.
	close(allowBlock)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mon.State().Blocked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st = mon.State()
	if !st.Blocked || st.State != "blocked_monitor_lost" || st.Transitions != 1 || st.LastError != "" {
		t.Fatalf("expected confirmed blocked state after OnBlock success, got %+v", st)
	}

	// Bring the monitor target back online to trigger AutoRecover -> OnUnblock.
	recoverLn, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("failed to reopen listener on %s: %v", addr, err)
	}
	defer recoverLn.Close()
	go func() {
		for {
			c, err := recoverLn.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	// Wait for OnUnblock to be attempted and fail twice.
	select {
	case <-unblockFailedTwice:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for failed OnUnblock attempts; state=%+v calls=%d", mon.State(), unblockCalls.Load())
	}

	time.Sleep(10 * time.Millisecond)
	st = mon.State()
	if !st.Blocked || st.State != "blocked_monitor_lost" || st.Transitions != 1 {
		t.Fatalf("failed OnUnblock must keep blocked state until confirmed: %+v", st)
	}
	if st.LastError != "UNBLOCK_FAILED" {
		t.Fatalf("expected recorded OnUnblock failure, got %+v", st)
	}

	// Allow OnUnblock to succeed and verify transition back to monitoring.
	close(allowUnblock)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !mon.State().Blocked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st = mon.State()
	if st.Blocked || st.State != "monitoring" || st.Transitions != 2 || st.LastError != "" {
		t.Fatalf("expected unblocked monitoring state after OnUnblock success, got %+v", st)
	}
}
