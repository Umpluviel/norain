package nrp

import (
	"crypto/tls"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// Withhold the peer's TLS close alert until after the application frame has
// been delivered. Closing the raw socket here risks a TCP reset when the alert
// is in flight. The two cases isolate each endpoint without a VM or bridge.
func TestFramedTLSShutdown(t *testing.T) {
	root := filepath.Join(t.TempDir(), "net")
	if _, e := Init(root); e != nil {
		t.Fatal(e)
	}
	n, e := Load(filepath.Join(root, "C1"))
	if e != nil {
		t.Fatal(e)
	}
	for _, side := range []string{"responder", "initiator", "silent-peer"} {
		t.Run(side, func(t *testing.T) {
			listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			listener.SetDeadline(time.Now().Add(3 * time.Second))
			a := Address{Device: n.Device, Host: Host, Port: listener.Addr().(*net.TCPAddr).Port}
			done := make(chan error, 1)
			var peer *tls.Conn
			if side == "responder" {
				service := Service{node: n, address: a, healthOnly: true}
				go func() {
					raw, e := listener.Accept()
					if e == nil {
						service.handle(raw, func() {})
					}
					done <- e
				}()
				peer, e = n.Dial(a.Device, a.Port)
				if e != nil {
					t.Fatal(e)
				}
				defer peer.Close()
				msg := Object{"action": "status", "operation_id": ID(), "network": n.Network, "version": 1}
				if e = Send(peer, msg); e != nil {
					t.Fatal(e)
				}
				reply, e := Receive(peer)
				if e != nil || reply["operation_id"] != msg["operation_id"] || reply["state"] != "running" {
					t.Fatal("invalid reply", reply, e)
				}
			} else {
				go func() { _, e := Call(n, a, Object{"action": "status"}); done <- e }()
				raw, e := listener.Accept()
				if e != nil {
					t.Fatal(e)
				}
				peer = tls.Server(raw, n.Config)
				defer peer.Close()
				peer.SetDeadline(time.Now().Add(3 * time.Second))
				req, e := Receive(peer)
				if e != nil {
					t.Fatal(e)
				}
				if e = Send(peer, Object{"operation_id": req["operation_id"], "version": 1, "state": "running", "device": n.Device}); e != nil {
					t.Fatal(e)
				}
			}
			var scratch [1]byte
			if _, e := peer.Read(scratch[:]); e != io.EOF {
				t.Fatal("expected close_notify", e)
			}
			select {
			case e := <-done:
				t.Fatal("closed before delayed peer alert", e)
			case <-time.After(20 * time.Millisecond):
			}
			if side == "silent-peer" {
				select {
				case e := <-done:
					if e != nil {
						t.Fatal("valid reply lost", e)
					}
				case <-time.After(1500 * time.Millisecond):
					t.Fatal("unbounded close")
				}
				return
			}
			if e := peer.CloseWrite(); e != nil {
				t.Fatal(e)
			}
			select {
			case e := <-done:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stalled shutdown")
			}
		})
	}
}
