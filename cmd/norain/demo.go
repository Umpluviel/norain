package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
)

// demo uses disposable identities and real local sockets. Nothing is persisted.
func demo(ctx context.Context) error {
	fmt.Println("本机回环演示 · 三套独立用户态 IP 栈 · WireGuard over ICE")
	var keys []identity.Keys
	var listeners []net.Listener
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	for _, name := range []string{"A", "B", "C"} {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			return e
		}
		listeners = append(listeners, l)
		k, e := identity.Generate(name, l.Addr().String())
		if e != nil {
			return e
		}
		keys = append(keys, k)
	}
	r, e := identity.Create(keys[0])
	if e != nil {
		return e
	}
	for _, k := range keys[1:] {
		r, e = r.Invite(keys[0], k.Request())
		if e != nil {
			return e
		}
	}
	var nodes []*network.Node
	for i, k := range keys {
		listeners[i].Close()
		n, e := network.Start(ctx, k, r, network.Options{Loopback: true, Family: "4"})
		if e != nil {
			return e
		}
		nodes = append(nodes, n)
		defer n.Close()
	}
	check := func(a, b *network.Node) error {
		until := time.Now().Add(15 * time.Second)
		for time.Now().Before(until) {
			for _, s := range a.Status() {
				if s.IP != b.Tunnel.IP || !strings.HasPrefix(s.Path, "direct/") {
					continue
				}
				start := time.Now()
				if e := a.Tunnel.Ping(s.IP, 2*time.Second); e != nil {
					return fmt.Errorf("%s -> %s: %w", a.Tunnel.IP, s.IP, e)
				}
				fmt.Printf("%s -> %s  %s  ICMP reply %s\n", a.Tunnel.IP, s.IP, s.Path, time.Since(start))
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		return fmt.Errorf("ICE timeout: %+v", a.Status())
	}
	for _, a := range nodes {
		for _, b := range nodes {
			if a != b {
				if e := check(a, b); e != nil {
					return e
				}
			}
		}
	}
	nodes[0].Close()
	fmt.Println("A 已停止，重新检查 B 和 C")
	if e := check(nodes[1], nodes[2]); e != nil {
		return e
	}
	return check(nodes[2], nodes[1])
}
