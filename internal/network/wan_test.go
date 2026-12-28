package network

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/ice/v4"

	"norain.local/norain/internal/identity"
)

// These opt-in checks require a dedicated three-device test roster. No
// external endpoint or credential is compiled into a test or release binary.
func TestWANResponder(t *testing.T) {
	if os.Getenv("NORAIN_TEST_ECHO") != "1" {
		t.Skip("set NORAIN_TEST_ECHO=1 on a test TUN host")
	}
	const address = "10.66.0.1:23000"
	tcp, e := net.Listen("tcp4", address)
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	udp, e := net.ListenPacket("udp4", address)
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	expiry := time.Now().Add(120 * time.Second)
	tcp.(*net.TCPListener).SetDeadline(expiry)
	udp.SetDeadline(expiry)
	c, e := tcp.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, e = io.CopyN(c, c, 65536); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 1200)
	n, a, e := udp.ReadFrom(buf)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = udp.WriteTo(buf[:n], a); e != nil {
		t.Fatal(e)
	}
	t.Log("Linux TUN echoed 65536 TCP bytes and", n, "UDP bytes")
}

func labNode(t *testing.T, dir string, drop *atomic.Bool) *Node {
	t.Helper()
	k, e := identity.Read[identity.Keys](filepath.Join(dir, "device.key"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := identity.Read[identity.Roster](filepath.Join(dir, "network.nri"))
	if e != nil {
		t.Fatal(e)
	}
	opt := Options{Family: "4"}
	if drop != nil {
		local := netip.MustParseAddr(os.Getenv("NORAIN_TEST_LAN"))
		pc, e := net.ListenPacket("udp4", netip.AddrPortFrom(local, 0).String())
		if e != nil {
			t.Fatal(e)
		}
		mux := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: faultSocket{pc, drop}})
		t.Cleanup(func() { mux.Close() })
		opt.mux = mux
	}
	n, e := Start(t.Context(), k, r, opt)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(n.Close)
	return n
}

func TestWANDirect(t *testing.T) {
	dir := os.Getenv("NORAIN_TEST_DIRECT")
	if dir == "" {
		t.Skip("set NORAIN_TEST_DIRECT to the test profile path")
	}
	a := labNode(t, dir, nil)
	b := &Node{me: a.roster.Members[0]}
	waitPath(t, a, b, "direct/udp4", false)
	ping(t, a, b)
	target := netip.AddrPortFrom(b.me.IP, 23000)
	c, e := a.Tunnel.Net.DialContextTCPAddrPort(t.Context(), target)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	payload := make([]byte, 65536)
	rand.Read(payload)
	if _, e = c.Write(payload); e != nil {
		t.Fatal(e)
	}
	out := make([]byte, len(payload))
	if _, e = io.ReadFull(c, out); e != nil || !bytes.Equal(out, payload) {
		t.Fatalf("TCP echo %v", e)
	}
	u, e := a.Tunnel.Net.DialUDPAddrPort(netip.AddrPort{}, target)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = u.Write(payload[:1200]); e != nil {
		t.Fatal(e)
	}
	n, e := u.Read(out)
	if e != nil || n != 1200 || !bytes.Equal(out[:n], payload[:n]) {
		t.Fatalf("UDP echo %d: %v", n, e)
	}
	t.Logf("WAN TCP 65536 and UDP 1200 random bytes echoed, status %+v", a.Status())
}

func TestWANRelay(t *testing.T) {
	dir := os.Getenv("NORAIN_TEST_RELAY")
	if dir == "" {
		t.Skip("set NORAIN_TEST_RELAY, NORAIN_TEST_LAN for two outbound profiles")
	}
	var drop atomic.Bool
	b := labNode(t, dir, &drop)
	c := labNode(t, filepath.Join(dir, "peer"), &drop)
	waitPath(t, b, c, "direct", true)
	checkStream := persistentStream(t, b, c)
	checkStream("before")
	drop.Store(true)
	waitPath(t, b, c, "TURN", false)
	waitPath(t, c, b, "TURN", false)
	checkStream("relayed")
	ping(t, b, c)
	traffic(t, b, c)
	drop.Store(false)
	waitPath(t, b, c, "direct", true)
	waitPath(t, c, b, "direct", true)
	checkStream("restored")
	ping(t, c, b)
}
