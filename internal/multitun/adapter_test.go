package multitun

import (
	"context"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.zx2c4.com/wireguard/tun"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type testNIC struct {
	tun.Device
	outbound, inbound chan []byte
	stopped           chan struct{}
	once              sync.Once
}

func (d *testNIC) BatchSize() int { return 1 }
func (d *testNIC) Read(b [][]byte, sizes []int, off int) (int, error) {
	select {
	case <-d.stopped:
		return 0, net.ErrClosed
	case p := <-d.outbound:
		sizes[0] = copy(b[0][off:], p)
		return 1, nil
	}
}
func (d *testNIC) Write(b [][]byte, off int) (int, error) {
	select {
	case <-d.stopped:
		return 0, net.ErrClosed
	case d.inbound <- append([]byte(nil), b[0][off:]...):
		return 1, nil
	}
}
func (d *testNIC) Close() error { d.once.Do(func() { close(d.stopped) }); return nil }

func echoFrame(src, dst string, reply bool) []byte {
	kind := ipv4.ICMPTypeEcho
	if reply {
		kind = ipv4.ICMPTypeEchoReply
	}
	body, _ := (&icmp.Message{Type: kind, Body: &icmp.Echo{ID: 4, Seq: 1}}).Marshal(nil)
	b := make([]byte, 20, 20+len(body))
	b[0], b[3], b[8], b[9] = 0x45, byte(20+len(body)), 64, 1
	copy(b[12:], net.ParseIP(src).To4())
	copy(b[16:], net.ParseIP(dst).To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(b[i])*256 + uint32(b[i+1])
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	b[10], b[11] = ^byte(sum>>8), ^byte(sum)
	return append(b, body...)
}

func TestAdapterSeparatesIdenticalIPs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nic := &testNIC{outbound: make(chan []byte, 5), inbound: make(chan []byte, 5), stopped: make(chan struct{})}
	a, other := net.Pipe()
	b, lab := net.Pipe()
	defer other.Close()
	defer lab.Close()
	lab.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, nic, []Port{
			{Local: netip.MustParseAddr("198.19.1.1"), Conn: a},
			{Local: netip.MustParseAddr("198.19.2.1"), Conn: b},
		})
	}()
	// First network never reads. Its queue must not block the second one.
	nic.outbound <- echoFrame("198.19.1.1", "198.19.1.2", false)
	nic.outbound <- echoFrame("198.19.1.1", "198.19.2.3", false)
	nic.outbound <- echoFrame("198.19.2.1", "198.19.2.2", false)
	if got, e := ReadPacket(lab); e != nil || string(got) != string(echoFrame("10.66.0.1", "10.66.0.2", false)) {
		t.Fatalf("outbound %x %v", got, e)
	}
	other.Close()
	if err := WritePacket(lab, echoFrame("10.66.0.2", "10.66.0.1", true)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-nic.inbound:
		if string(got) != string(echoFrame("198.19.2.2", "198.19.2.1", true)) {
			t.Fatalf("inbound %x", got)
		}
	case <-ctx.Done():
		t.Fatal("reply lost")
	}
	lab.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("adapter outlived all profiles")
	}
}

func TestAdapterReportsEachConnectionGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	nic := &testNIC{outbound: make(chan []byte), inbound: make(chan []byte), stopped: make(chan struct{})}
	first, remote := net.Pipe()
	second, replacement := net.Pipe()
	defer remote.Close()
	defer replacement.Close()
	states := make(chan bool, 6)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, nic, []Port{{Local: netip.MustParseAddr("198.19.1.1"), Conn: first,
			Changed: func(up bool) { states <- up }, Reopen: func(context.Context) (net.Conn, error) { return second, nil }}})
	}()
	wait := func(want bool) {
		t.Helper()
		select {
		case got := <-states:
			if got != want {
				t.Fatalf("got %v, want %v", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing connection transition")
		}
	}
	wait(true)
	remote.Close()
	wait(false)
	wait(true)
	cancel()
	wait(false)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
