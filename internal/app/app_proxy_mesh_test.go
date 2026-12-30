package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	socks "golang.org/x/net/proxy"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/proxy"
)

// Each pair has the same names, virtual addresses and SOCKS port, with its own
// keys, grant, authenticated member service and private userspace tunnel. The
// exit's only destination is an in-memory echo connection tagged by the mesh.
func appProxyMesh(t *testing.T, tag string) *Runtime {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	seed, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	host, err := identity.Generate("Gateway", seed.Addr().String())
	seed.Close()
	check(err)
	user, err := identity.Generate("Client", "")
	check(err)
	r, err := identity.Create(host)
	check(err)
	r, err = r.Invite(host, user.Request())
	check(err)
	start := func(k identity.Keys) *network.Node {
		n, err := network.Start(t.Context(), k, r, network.Options{Loopback: true, Family: "4"})
		check(err)
		t.Cleanup(n.Close)
		return n
	}
	gateway := start(host)
	x := proxy.Exit{
		ID: host.Device.ID(), Name: "Shared",
		Grant:   proxy.Grant{User: "guest", Password: "only-" + tag},
		Address: netip.AddrPortFrom(gateway.Tunnel.IP, 1080),
	}
	l, err := gateway.Tunnel.ListenTCP(x.Address.Port())
	check(err)
	dial := func(_ context.Context, proto, target string) (net.Conn, error) {
		if proto != "tcp" || target != "echo.invalid:443" {
			return nil, fmt.Errorf("unexpected test destination %s %s", proto, target)
		}
		c, peer := net.Pipe()
		go func() {
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := io.WriteString(peer, tag); err == nil {
				io.Copy(peer, peer)
			}
		}()
		return c, nil
	}
	server := proxy.NewServer(gateway.Tunnel, dial, func(ip netip.Addr, id string, public bool) (proxy.Grant, bool) {
		return x.Grant, !public && ip == r.Members[1].IP && id == x.Grant.User
	})
	go server.Serve(t.Context(), l, false)
	api, err := gateway.ServeMembers(func(m identity.Member, w http.ResponseWriter, req *http.Request) {
		if m.ID() != user.Device.ID() || req.URL.Path != "/exit" || req.Method != http.MethodGet {
			http.NotFound(w, req)
			return
		}
		json.NewEncoder(w).Encode(x)
	})
	check(err)
	t.Cleanup(func() { api.Close() })
	client, err := New(t.Context(), start(user), r, t.TempDir())
	check(err)
	t.Cleanup(func() { client.Close() })
	return client
}

func TestAppProxyOverlappingMeshes(t *testing.T) {
	a, b := appProxyMesh(t, "A"), appProxyMesh(t, "B")
	command := func(rt *Runtime, action string) *AppProxyStatus {
		t.Helper()
		r, err := rt.Do(t.Context(), Request{Action: action})
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return r.AppProxy
	}
	start := func(rt *Runtime) *AppProxyStatus {
		t.Helper()
		until := time.Now().Add(20 * time.Second)
		var err error
		for {
			_, err = rt.Do(t.Context(), Request{Action: "app-start", Peer: "Gateway"})
			if err == nil {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("exit did not become available: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		s := command(rt, "app-status")
		if s == nil || !s.Running || !s.Ready || s.Password != "" || s.User != "" {
			t.Fatal("exit not ready or exposed credentials")
		}
		addr, err := netip.ParseAddrPort(s.Address)
		if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 || addr.Port() != s.Port {
			t.Fatal("proxy must bind a loopback port")
		}
		c := command(rt, "app-credentials")
		if c == nil || c.User == "" || c.Password == "" || c.Address != s.Address {
			t.Fatal("missing proxy credentials")
		}
		return c
	}
	first, second := start(a), start(b)
	if first.Address == second.Address || first.Password == second.Password || first.ExitID == second.ExitID {
		t.Fatal("network identities share a local listener, credential, or exit")
	}
	connect := func(address string, auth *AppProxyStatus, want string) net.Conn {
		t.Helper()
		d, err := socks.SOCKS5("tcp4", address, &socks.Auth{User: auth.User, Password: auth.Password}, &net.Dialer{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		c, err := d.(socks.ContextDialer).DialContext(ctx, "tcp", "echo.invalid:443")
		if err != nil {
			if want != "" || ctx.Err() != nil {
				t.Fatal(err)
			}
			return nil
		}
		t.Cleanup(func() { c.Close() })
		if want == "" {
			t.Fatal("other profile's credentials accepted")
		}
		c.SetDeadline(time.Now().Add(6 * time.Second))
		var tag [1]byte
		if _, err = io.ReadFull(c, tag[:]); err != nil || string(tag[:]) != want {
			t.Fatalf("got exit %q, want %q, err=%v", tag, want, err)
		}
		return c
	}
	left, right := connect(first.Address, first, "A"), connect(second.Address, second, "B")
	connect(second.Address, first, "")
	command(a, "app-stop")
	left.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := left.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("stopped network kept a session open")
	}
	right.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(right, "alive"); err != nil {
		t.Fatal(err)
	}
	var reply [5]byte
	if _, err := io.ReadFull(right, reply[:]); err != nil || string(reply[:]) != "alive" {
		t.Fatal("stopping one app proxy interrupted the other", err)
	}
	connect(second.Address, second, "B")
	command(b, "app-revoke")
	right.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := right.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatal("revoking credentials kept a session open")
	}
	if s := command(b, "app-status"); s == nil || s.Configured || s.Running {
		t.Fatal("revoked configuration persisted")
	}
}
