package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestUDPMessageBoundaries(t *testing.T) {
	d, err := Select(t.Context(), Auto, Datagram, func(context.Context, Mode) (Session, error) {
		return testSession(), nil
	})
	if err != nil || d.Limit != 1200 {
		t.Fatalf("limit: %+v %v", d, err)
	}
	socket := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := socket(), socket()
	var reader UDPReader
	for _, pair := range [][2]*net.UDPConn{{a, b}, {b, a}} {
		tx, rx := pair[0], pair[1]
		packets := [][]byte{{1, 2, 0, 3}, {}, bytes.Repeat([]byte{7}, d.Limit), bytes.Repeat([]byte{8}, d.Limit+1), bytes.Repeat([]byte{9}, 8192), {4}}
		for _, payload := range packets {
			if n, err := tx.WriteToUDP(payload, rx.LocalAddr().(*net.UDPAddr)); err != nil || n != len(payload) {
				t.Fatalf("write %d: %d %v", len(payload), n, err)
			}
		}
		if _, _, err := reader.Read(rx, Decision{}); err != ErrNotNegotiated {
			t.Fatalf("unnegotiated: %v", err)
		}
		var first []byte
		for i, payload := range packets {
			got, from, err := reader.Read(rx, d)
			if from != tx.LocalAddr().(*net.UDPAddr).AddrPort() {
				t.Fatalf("sender=%v err=%v", from, err)
			}
			if len(payload) > d.Limit {
				if err != ErrTooLarge || got != nil {
					t.Fatalf("oversize delivered %d bytes, err=%v", len(got), err)
				}
				continue
			}
			if err != nil || !bytes.Equal(got, payload) || got == nil {
				t.Fatalf("packet %d: got=%d err=%v", i, len(got), err)
			}
			if i == 0 {
				first = got
			}
		}
		if !bytes.Equal(first, packets[0]) {
			t.Fatal("previous packet aliased receive buffer")
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if got, _, err := reader.Read(b, d); !errors.Is(err, net.ErrClosed) || got != nil {
		t.Fatalf("closed socket returned %v %v", got, err)
	}
}

func TestDatagramLimit(t *testing.T) {
	for _, limits := range [][4]int{{50, 60, 70, 50}, {60, 30, 40, 30}, {100000, 100000, 100000, MaxPayload}} {
		s := testSession()
		s.Local.DatagramBytes, s.Peer.DatagramBytes, s.Confirmed.DatagramBytes = limits[0], limits[1], limits[2]
		d, err := Select(t.Context(), UDP, Datagram, func(context.Context, Mode) (Session, error) { return s, nil })
		if err != nil || d.Limit != limits[3] || d.CheckDatagram(make([]byte, d.Limit)) != nil || d.CheckDatagram(make([]byte, d.Limit+1)) != ErrTooLarge {
			t.Fatalf("limits=%v decision=%+v err=%v", limits, d, err)
		}
	}
}
