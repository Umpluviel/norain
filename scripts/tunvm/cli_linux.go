//go:build linux && norain_tun_guest

package main

import (
	"context"
	"fmt"
	"net"
	"norain.local/norain/internal/nrp"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

func waitUntil(label string, f func() bool) {
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(30 * time.Millisecond) {
		if f() {
			return
		}
	}
	panic("timeout " + label)
}

// This checks the two CLI lifecycles and recovery. Data path verification
// runs separately in trial() with distinct kernel routing tables.
func cliProbe(ctx context.Context) {
	root := "/tmp/cli"
	_, err := nrp.Init(root)
	must(err)
	c, e := nrp.Load(root + "/C1")
	must(e)
	s, e := nrp.Load(root + "/S1")
	must(e)
	command := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "/norains", args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd
	}
	server := command("server", "tun", "serve", "--home", s.Home, "--name", "srv0", "--mode", "lan", "--addresses", "10.84.0.2/32", "--endpoint", "C1", "--allowed-ips", "10.84.0.1/32", "--apply", "--json")
	must(server.Start())
	var sa nrp.Address
	waitUntil("server", func() bool { sa, e = nrp.Local(s); return e == nil })
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	ready := make(chan nrp.Address, 1)
	done := make(chan error, 1)
	go func() { done <- nrp.Serve(child, c, 0, func(a nrp.Address) { ready <- a }) }()
	var ca nrp.Address
	select {
	case ca = <-ready:
	case e := <-done:
		panic(fmt.Sprint(e))
	case <-ctx.Done():
		panic(ctx.Err())
	}
	_, e = nrp.Call(c, ca, nrp.Object{"action": "connect", "locator": "S1@" + strconv.Itoa(sa.Port)})
	must(e)
	r, e := nrp.Call(c, ca, nrp.Object{"action": "request_send", "target": "S1", "grant_action": "ip_tunnel", "ttl_seconds": 120})
	must(e)
	_, e = nrp.Call(s, sa, nrp.Object{"action": "grant_approve", "id": r["grant"].(nrp.Object)["id"]})
	must(e)
	const dns = "/etc/resolv.conf"
	original, err := os.ReadFile(dns)
	must(err)
	exists := func(name string) bool { _, e := net.InterfaceByName(name); return e == nil }
	for i, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGTERM, syscall.SIGKILL} {
		client := command("client", "tun", "run", "--home", c.Home, "--name", "cli0", "--mode", "lan", "--addresses", "10.84.0.1/24", "--endpoint", "S1", "--allowed-ips", "10.84.0.2/32", "--dns", "10.84.0.2", "--apply", "--json")
		must(client.Start())
		waitUntil("CLI DNS", func() bool {
			b, _ := os.ReadFile(dns)
			return exists("cli0") && exists("srv0") && string(b) == "nameserver 10.84.0.2\n"
		})
		const changed = "nameserver 192.0.2.89\n"
		if i == 1 {
			must(os.WriteFile(dns, []byte(changed), 0644))
		}
		must(client.Process.Signal(signal))
		e = client.Wait()
		if i == 1 {
			check(e != nil, "external resolver change went unnoticed")
			restore := func(home string) error {
				cmd := command("client", "tun", "restore", "--home", home, "--name", "cli0", "--apply", "--json")
				cmd.Stdout = nil
				return cmd.Run()
			}
			check(restore(c.Home) != nil, "external resolver change overwritten")
			b, err := os.ReadFile(dns)
			must(err)
			check(string(b) == changed, "external content lost")
			must(os.WriteFile(dns, []byte("nameserver 10.84.0.2\n"), 0644))
			check(restore(root+"/C2") != nil, "wrong owner restored DNS")
			b, err = os.ReadFile(dns)
			must(err)
			check(string(b) == "nameserver 10.84.0.2\n", "wrong owner changed DNS")
			must(restore(c.Home))
			fmt.Println("CHECK cli=restore external_change=preserved wrong_owner=rejected explicit_rollback=passed")
		} else if signal == syscall.SIGTERM {
			must(e)
		} else {
			check(e != nil, "expected abnormal exit")
		}
		waitUntil("CLI rollback", func() bool {
			b, _ := os.ReadFile(dns)
			_, err := os.Stat("/etc/.norain-tun-dns.json")
			return os.IsNotExist(err) && string(b) == string(original) && !exists("cli0")
		})
		fmt.Printf("CHECK cli=run signal=%d resolver=restored client_link=removed\n", signal)
		if signal == syscall.SIGKILL {
			_, e = nrp.Call(s, sa, nrp.Object{"action": "grant_revoke", "id": r["grant"].(nrp.Object)["id"]})
			must(e)
		}
		waitUntil("server tunnel removal", func() bool { return !exists("srv0") })
		fmt.Printf("CHECK cli=serve signal=%d grant_revoked=%t server_link=removed\n", signal, signal == syscall.SIGKILL)
	}
	must(command("client", "tun", "restore", "--home", c.Home, "--name", "cli0", "--apply", "--json").Run())
	cancel()
	must(<-done)
	must(server.Process.Signal(syscall.SIGTERM))
	must(server.Wait())
	fmt.Println("CHECK cli=restore idempotent=true")
}
