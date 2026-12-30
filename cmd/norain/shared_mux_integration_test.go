package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/network/tunnel"
)

// Only the OS adapter is replaced. Both profiles use real authenticated
// local control connections, independent ICE pairs and WireGuard keys.
func TestSharedMuxOverlappingNetworks(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root := profile(t.TempDir())
	check(root.networks(t.Context(), []string{"add", "Lab"}))
	lab, err := root.selectNetwork("Lab")
	check(err)

	start := func(d profile, k identity.Keys, r identity.Roster) (*network.Node, func()) {
		t.Helper()
		check(identity.Write(d.path("device.key"), k))
		check(d.save(r))
		admin, err := d.local()
		check(err)
		closeAdmin := sync.OnceFunc(admin.close)
		t.Cleanup(closeAdmin)
		n, err := network.Start(t.Context(), k, r, network.Options{Loopback: true, Family: "4", ProgramVersion: version})
		check(err)
		t.Cleanup(n.Close)
		rt, err := app.New(t.Context(), n, r, string(d))
		check(err)
		admin.active.Store(rt)
		stop := sync.OnceFunc(func() {
			admin.active.Store(nil)
			if err := rt.Close(); err != nil {
				t.Error(err)
			}
			n.Close()
			closeAdmin()
		})
		t.Cleanup(stop)
		return n, stop
	}
	var stopFirst func()
	var peers []*network.Node
	for i, d := range []profile{root, lab} {
		seed, err := net.Listen("tcp4", "127.0.0.1:0")
		check(err)
		owner, err := identity.Generate("Local", seed.Addr().String())
		seed.Close()
		check(err)
		peer, err := identity.Generate("Peer", "")
		check(err)
		r, err := identity.Create(owner)
		check(err)
		r, err = r.Invite(owner, peer.Request())
		check(err)
		_, stop := start(d, owner, r)
		if i == 0 {
			stopFirst = stop
		}
		n, _ := start(profile(t.TempDir()), peer, r)
		peers = append(peers, n)
	}

	// The memory-backed adapter gives us a real IP stack with both aliases.
	// No system routes, Wintun driver or elevation are needed.
	ips := []netip.Addr{netip.MustParseAddr("198.19.1.1"), netip.MustParseAddr("198.19.2.1")}
	ctx, cancel := context.WithCancel(t.Context())
	opened := make(chan *netstack.Net, 1)
	done := make(chan error, 1)
	plan, err := root.sharedPlan([]string{"default=1", "Lab=2"})
	check(err)
	go func() {
		done <- root.runShared(ctx, plan, func(got []netip.Addr) (tun.Device, error) {
			if !slices.Equal(got, ips) {
				return nil, fmt.Errorf("unexpected adapter addresses %v", got)
			}
			dev, stack, err := netstack.CreateNetTUN(got, nil, tunnel.MTU)
			if err == nil {
				opened <- stack
			}
			return dev, err
		}, "")
	}()
	var host *netstack.Net
	select {
	case host = <-opened:
	case err := <-done:
		cancel()
		t.Fatalf("adapter did not open: %v", err)
	case <-time.After(12 * time.Second):
		cancel()
		t.Fatal("shared adapter startup timed out")
	}
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(8 * time.Second):
			t.Error("shared adapter did not stop")
		}
	}()
	ping := func(local netip.Addr) error {
		p, err := host.DialPingAddr(local, local.Next())
		if err != nil {
			return err
		}
		defer p.Close()
		tag := local.AsSlice()
		req := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{Seq: 1, Data: tag}}
		data, err := req.Marshal(nil)
		if err != nil {
			return err
		}
		p.SetReadDeadline(time.Now().Add(time.Second))
		if _, err = p.Write(data); err != nil {
			return err
		}
		var buf [128]byte
		n, from, err := p.ReadFrom(buf[:])
		if err != nil {
			return err
		}
		reply, err := icmp.ParseMessage(1, buf[:n])
		if err != nil {
			return err
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || reply.Type != ipv4.ICMPTypeEchoReply || !bytes.Equal(echo.Data, tag) || from.String() != local.Next().String() {
			return fmt.Errorf("incorrect echo from %v for %v", from, local)
		}
		return nil
	}
	// Start both probes together while the independent ICE paths converge.
	replies := make(chan error, len(ips))
	for _, ip := range ips {
		go func() {
			deadline := time.Now().Add(20 * time.Second)
			for {
				err := ping(ip)
				if err == nil || time.Now().After(deadline) {
					if err != nil {
						err = fmt.Errorf("ping %v: %w", ip.Next(), err)
					}
					replies <- err
					return
				}
			}
		}()
	}
	for range ips {
		if err := <-replies; err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		return
	}
	saved, err := root.readSlots()
	check(err)
	if len(saved) != 2 || saved[plan[0].deviceID] != 1 || saved[plan[1].deviceID] != 2 {
		t.Fatal("running adapter did not persist confirmed slots")
	}

	var labClient, labServer net.Conn
	for i, peer := range peers {
		// Identical UDP ports and peer addresses in both meshes. A reply is
		// tagged by the actual receiver so swapped networks cannot pass.
		udp, err := peer.Tunnel.ListenUDP(20101)
		check(err)
		defer udp.Close()
		c, err := host.DialUDPAddrPort(netip.AddrPortFrom(ips[i], 20100), netip.AddrPortFrom(ips[i].Next(), 20101))
		check(err)
		defer c.Close()
		deadline := time.Now().Add(4 * time.Second)
		c.SetDeadline(deadline)
		udp.SetDeadline(deadline)
		_, err = c.Write([]byte("to-peer"))
		check(err)
		var buf [32]byte
		n, from, err := udp.ReadFrom(buf[:])
		check(err)
		if string(buf[:n]) != "to-peer" || from.String() != "10.66.0.1:20100" {
			t.Fatalf("wrong datagram or wire source %v", from)
		}
		_, err = udp.WriteTo([]byte{byte(i)}, from)
		check(err)
		n, err = c.Read(buf[:])
		check(err)
		if n != 1 || buf[0] != byte(i) {
			t.Fatalf("UDP crossed networks for %v", ips[i])
		}

		// An unsolicited peer TCP connection must reach the correct alias.
		l, err := host.ListenTCPAddrPort(netip.AddrPortFrom(ips[i], 20102))
		check(err)
		defer l.Close()
		dialCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		conn, err := peer.Tunnel.Dial(dialCtx, "tcp", netip.MustParseAddrPort("10.66.0.1:20102"))
		stop()
		check(err)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		_, err = io.WriteString(conn, "to-host")
		check(err)
		timeout := time.AfterFunc(4*time.Second, func() { l.Close() })
		server, err := l.Accept()
		timeout.Stop()
		check(err)
		defer server.Close()
		server.SetDeadline(time.Now().Add(4 * time.Second))
		_, err = io.ReadFull(server, buf[:7])
		check(err)
		fromIP, err := netip.ParseAddrPort(server.RemoteAddr().String())
		check(err)
		if string(buf[:7]) != "to-host" || fromIP.Addr() != ips[i].Next() {
			t.Fatalf("wrong TCP payload or mapped peer %v", fromIP)
		}
		if i == 1 {
			labClient, labServer = conn, server
		}
	}
	stopFirst()
	if err := ping(ips[0]); err == nil {
		t.Fatal("stopped network reachable through the other mesh")
	}
	// Keep an established connection alive as well as testing new traffic.
	labClient.SetDeadline(time.Now().Add(4 * time.Second))
	labServer.SetDeadline(time.Now().Add(4 * time.Second))
	_, err = io.WriteString(labServer, "still-here")
	check(err)
	var response [10]byte
	_, err = io.ReadFull(labClient, response[:])
	check(err)
	if string(response[:]) != "still-here" {
		t.Fatal("stopping default affected the Lab TCP session")
	}
	check(ping(ips[1]))
}
