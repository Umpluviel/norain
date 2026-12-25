package nrp

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// Limit the test's blocked write but verify that production requested a finite
// send budget independent of the optional response timer.
type transferControlPipe struct {
	net.Conn
	writeBudget time.Duration
}

func (p *transferControlPipe) SetWriteDeadline(d time.Time) error {
	p.writeBudget = time.Until(d)
	return p.Conn.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))
}

type delayedTransferFrame struct{ net.Conn }

func (p delayedTransferFrame) Write(b []byte) (int, error) {
	// Simulate a slow control pipe, not a slow reply. No scheduling race with the reader.
	time.Sleep(10 * time.Millisecond)
	return p.Conn.Write(b)
}

func TestTransferReplyTimeoutPhases(t *testing.T) {
	old := transferControlTimeout
	defer func() { transferControlTimeout = old }()
	req := Object{"action": "transfer_send", "task_id": "delayed-request"}
	client := &Node{}
	invoke := func(c net.Conn) error {
		_, err := callOnConn(client, Address{Device: "C1"}, req, c)
		return err
	}
	t.Run("delayed-request-before-stalled-reply", func(t *testing.T) {
		transferControlTimeout = time.Millisecond
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		if err := b.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- invoke(delayedTransferFrame{a}) }()
		frame, err := Receive(b)
		if err != nil || frame["task_id"] != req["task_id"] || frame["action"] != req["action"] || frame["operation_id"] == "" || frame["operation_id"] == nil {
			t.Fatalf("request did not arrive intact: %+v %v", frame, err)
		}
		select {
		case e := <-done:
			if e == nil || e.Error() != "RESULT_UNKNOWN" {
				t.Fatalf("missing response: %v", e)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("response deadline did not fire")
		}
	})
	t.Run("default-allows-slow-reply", func(t *testing.T) {
		transferControlTimeout = 0
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		_ = a.SetReadDeadline(time.Now().Add(-time.Second))
		_ = b.SetDeadline(time.Now().Add(3 * time.Second))
		done := make(chan error, 1)
		go func() { done <- invoke(a) }()
		msg, err := Receive(b)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
		msg["device"] = "C1"
		if e := Send(b, msg); e != nil {
			t.Fatal(e)
		}
		if e := <-done; e != nil {
			t.Fatalf("default transfer rejected delayed response: %v", e)
		}
	})
	for _, timeout := range []time.Duration{0, time.Millisecond} {
		t.Run("blocked-send-"+timeout.String(), func(t *testing.T) {
			transferControlTimeout = timeout
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			p := &transferControlPipe{Conn: a}
			// Fail safely even if a regression clears both deadlines.
			abort := time.AfterFunc(2*time.Second, func() { _ = b.Close() })
			defer abort.Stop()
			err := invoke(p)
			if !errors.Is(err, os.ErrDeadlineExceeded) || p.writeBudget < time.Second || p.writeBudget > 15*time.Second {
				t.Fatalf("send must remain bounded and report a write failure: budget=%v error=%v", p.writeBudget, err)
			}
		})
	}
}
