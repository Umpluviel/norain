//go:build linux && norain_tun_guest

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"norain.local/norain/internal/nrp"
)

// Each namespace has one private datagram socket to the parent. The parent
// bridges those sockets only through a granted NRP QUIC IP channel.
func bootstrap(ctx context.Context, mode string) ([2]int, func()) {
	loopback()
	root := "/tmp/tun-lab-" + mode
	_, err := nrp.Init(root)
	must(err)
	run, cancel := context.WithCancel(ctx)
	var nodes = map[string]*nrp.Node{}
	var addresses = map[string]nrp.Address{}
	finished := make(chan error, 2)
	var fds [2]int
	var sockets [2]net.Conn
	for i := range fds {
		pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		must(e)
		fds[i] = pair[0]
		f := os.NewFile(uintptr(pair[1]), "adapter")
		sockets[i], err = net.FileConn(f)
		must(err)
		must(f.Close())
	}
	serverDone := make(chan struct{})
	for _, id := range []string{"S1", "C1"} {
		n, e := nrp.Load(root + "/" + id)
		must(e)
		nodes[id] = n
		opt := nrp.ServiceOptions{}
		if id == "S1" {
			opt.EnableQUIC = true
			opt.IPHandler = func(child context.Context, peer string, c net.Conn) {
				check(peer == "C1", "unexpected peer")
				defer close(serverDone)
				relay(child, sockets[0], c)
			}
		}
		ready := make(chan nrp.Address, 1)
		go func() {
			finished <- nrp.ServeHostWithOptions(run, n, nrp.Host, 0, func(a nrp.Address) { ready <- a }, opt)
		}()
		select {
		case a := <-ready:
			addresses[id] = a
		case e := <-finished:
			panic(fmt.Sprint(id, " startup ", e))
		case <-ctx.Done():
			panic(ctx.Err())
		}
	}
	call := func(id string, obj nrp.Object) nrp.Object {
		r, e := nrp.Call(nodes[id], addresses[id], obj)
		must(e)
		return r
	}
	call("C1", nrp.Object{"action": "connect", "locator": "S1@" + strconv.Itoa(addresses["S1"].Port)})
	exit, e := nrp.NewExitClient(nodes["C1"], "S1", "quic")
	must(e)
	reject := func() {
		c, e := exit.DialIP(ctx)
		check(c == nil && e != nil && e.Error() == "GRANT_REQUIRED", fmt.Sprint("expected refusal ", e))
	}
	reject()
	r := call("C1", nrp.Object{"action": "request_send", "target": "S1", "grant_action": "ip_tunnel", "ttl_seconds": 120})
	id := r["grant"].(nrp.Object)["id"]
	call("S1", nrp.Object{"action": "grant_approve", "id": id})
	c, e := exit.DialIP(ctx)
	must(e)
	clientDone := make(chan struct{})
	go func() { defer close(clientDone); relay(ctx, sockets[1], c) }()
	fmt.Println("CHECK nrp=quic grant=ip_tunnel before=GRANT_REQUIRED after=connected peer=C1")
	return fds, func() {
		call("S1", nrp.Object{"action": "grant_revoke", "id": id})
		for _, d := range []chan struct{}{serverDone, clientDone} {
			select {
			case <-d:
			case <-time.After(5 * time.Second):
				panic("revoke did not close IP connection")
			}
		}
		reject()
		exit.Close()
		cancel()
		for range 2 {
			must(<-finished)
		}
		fmt.Println("CHECK ip_tunnel revoked=closed redial=GRANT_REQUIRED")
	}
}
func relay(ctx context.Context, local, remote net.Conn) {
	done := make(chan struct{}, 2)
	copyPackets := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		b := make([]byte, nrp.MaxUDPPayload+1)
		for {
			n, e := src.Read(b)
			if e != nil {
				return
			}
			check(n > 0 && n <= nrp.MaxUDPPayload, "invalid packet size")
			w, e := dst.Write(b[:n])
			if e != nil {
				return
			}
			check(w == n, "short datagram")
		}
	}
	go copyPackets(local, remote)
	go copyPackets(remote, local)
	n := 2
	select {
	case <-ctx.Done():
	case <-done:
		n--
	}
	local.Close()
	remote.Close()
	for range n {
		<-done
	}
}
