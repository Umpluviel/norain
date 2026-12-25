package app

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

func TestForwardDatagramPreview(t *testing.T) {
	home := t.TempDir()
	for _, m := range []string{"auto", "udp", "quic", ""} {
		args := []string{"proxy", "forward", "--protocol", "nrp", "--endpoint", "S1", "--allow", "127.0.0.1:80", "--home", home, "--udp", "--dry-run"}
		if m != "" {
			args = append(args, "--transport", m)
		} else {
			m = "quic"
		}
		out := run(t, "C1", 0, args...)
		if out["udp"] != true || out["transport"] != m || out["network_io"] != false {
			t.Fatal(out)
		}
	}
	if _, e := planForward("C1", map[string]string{"--home": home, "--protocol": "nrp", "--endpoint": "S1", "--allow": "127.0.0.1:80", "--udp": "true", "--transport": "tcp"}); e == nil {
		t.Fatal("UDP via forced TCP")
	}
	out := run(t, "C1", 0, "proxy", "forward", "--protocol", "hy2", "--endpoint", "127.0.0.1:8443", "--home", home, "--dry-run")
	if out["transport"] != "quic" || out["protocol"] != "hy2" {
		t.Fatal(out)
	}
}

func TestForwardDatagramMultiplex(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	dst, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer dst.Close()
	target := dst.LocalAddr().String()
	tcp, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	stream := tcp.Addr().String()
	server, addr := c17NodeOptions(t, filepath.Join(root, "S1"), nrp.ServiceOptions{EnableQUIC: true, TCPExit: nrp.TCPPolicy{Allow: map[string][]string{"C1": {stream}}}, UDPExit: nrp.TCPPolicy{Allow: map[string][]string{"C1": {target}}}})
	home := filepath.Join(root, "C1")
	c17Node(t, home, nrp.TCPPolicy{})
	run(t, "C1", 0, "connect", fmt.Sprintf("S1@127.0.0.1:%d", addr.Port), "--home", home)
	grant := func(action string) string {
		id := run(t, "C1", 0, "client", "S1", "request", action, "--ttl", "120", "--home", home)["grant"].(map[string]any)["id"].(string)
		run(t, "S1", 0, "client", "approve", id, "--home", server.Home)
		return id
	}
	grant("tcp_connect")
	bound, stop := c17Forward(t, home, target+","+stream, map[string]string{"--transport": "auto", "--udp": "true"})
	wait := func(check func(proto.UDPStats) bool) proto.UDPStats {
		t.Helper()
		until := time.Now().Add(6 * time.Second)
		for {
			st, err := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
			if err != nil {
				t.Fatal(err)
			}
			if check(st.UDP) {
				return st.UDP
			}
			if time.Now().After(until) {
				t.Fatalf("UDP stats timeout: %+v", st)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	c, e := proto.DialSOCKS5UDP(t.Context(), proto.DialOptions{Endpoint: bound})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	send := func(b []byte) {
		t.Helper()
		if e := c.SendTo(target, b); e != nil {
			t.Fatal(e)
		}
	}
	send([]byte("before-grant"))
	wait(func(s proto.UDPStats) bool { return s.Denied == 1 && s.Connected == 0 && s.Active == 0 })
	id := grant("udp_connect")
	conn, e := proto.Dial(t.Context(), proto.DialOptions{Protocol: "http", Endpoint: bound, Target: stream})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = tcp.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	peer, e := tcp.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	send(make([]byte, nrp.MaxUDPPayload+1))
	wait(func(s proto.UDPStats) bool { return s.LastError == "DATAGRAM_TOO_LARGE" })
	var tx, rx int
	for _, b := range [][]byte{nil, []byte("zero\x00one"), bytes.Repeat([]byte{1}, nrp.MaxUDPPayload)} {
		send(b)
		_ = dst.SetDeadline(time.Now().Add(4 * time.Second))
		buf := make([]byte, 65535)
		n, a, e := dst.ReadFromUDP(buf)
		if e != nil || !bytes.Equal(buf[:n], b) {
			t.Fatalf("target got %d wanted %d, %v", n, len(b), e)
		}
		tx += n
		reply := []byte{byte(n), byte(n >> 8)}
		if _, e = dst.WriteToUDP(reply, a); e != nil {
			t.Fatal(e)
		}
		host, data, e := c.RecvFrom(3 * time.Second)
		if e != nil || host != target || !bytes.Equal(data, reply) {
			t.Fatalf("reply %q/%d: %v", host, len(data), e)
		}
		rx += len(data)
	}
	s := wait(func(s proto.UDPStats) bool { return s.Active == 1 && s.PacketsSent == 3 && s.PacketsReceived == 3 })
	if s.BytesSent != uint64(tx) || s.BytesReceived != uint64(rx) || s.Transport != "quic" || s.MaxPayload != nrp.MaxUDPPayload || s.Dropped != 2 {
		t.Fatal(s)
	}
	status := run(t, "S1", 0, "status", "--home", server.Home)
	exit := status["udp_exit"].(map[string]any)
	if status["quic_sessions"] != float64(1) || exit["bytes_in"] != float64(tx) || exit["bytes_out"] != float64(rx) {
		t.Fatalf("sessions=%v UDP=%v", status["quic_sessions"], exit)
	}
	for _, endpoint := range []struct{ role, home, side, field string }{{"C1", home, "client", "bytes_sent"}, {"S1", server.Home, "exit", "bytes_in"}} {
		v := run(t, endpoint.role, 0, "monitor", "overview", "--home", endpoint.home, "--accounting", endpoint.side)["accounting"].(map[string]any)
		if v[endpoint.side].(map[string]any)["udp"].(map[string]any)[endpoint.field] != float64(tx) {
			t.Fatal(v)
		}
	}
	t.Logf("UDP client→exit→target %d/%v/%d B, target→exit→client %d/%v/%d B", s.BytesSent, exit["bytes_in"], tx, rx, exit["bytes_out"], s.BytesReceived)
	run(t, "S1", 0, "client", "revoke", id, "--home", server.Home)
	wait(func(s proto.UDPStats) bool { return s.Active == 0 && s.Associations == 1 })
	send([]byte("revoked"))
	wait(func(s proto.UDPStats) bool { return s.Denied >= 2 && s.Dropped == 3 })
	_ = peer.SetDeadline(time.Now().Add(4 * time.Second))
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e := conn.Write([]byte("ok")); e != nil {
		t.Fatal(e)
	}
	got := make([]byte, 2)
	if _, e := io.ReadFull(peer, got); e != nil || string(got) != "ok" {
		t.Fatalf("shared stream interrupted: %v", e)
	}
	c.Close()
	wait(func(s proto.UDPStats) bool { return s.Associations == 0 })
	st := stop()
	if st.UDP.Active != 0 || st.Active != 0 || st.Paths["nrp"].Transport != "quic" || st.Fallbacks != 0 {
		t.Fatal(st)
	}
}
