//go:build linux && tunguardguest

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Send an ordinary host packet through the guest kernel's routing table,
// not through a core's userspace Ping helper.
func guestEcho(slot int) bool {
	local, remote := fmt.Sprintf("198.19.%d.1", slot), fmt.Sprintf("198.19.%d.2", slot)
	c, err := icmp.ListenPacket("ip4:icmp", local)
	if err != nil {
		return false
	}
	defer c.Close()
	payload := []byte("norain-guest-" + remote)
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: slot, Seq: 1, Data: payload}}
	packet, err := msg.Marshal(nil)
	must(err)
	must(c.SetDeadline(time.Now().Add(1250 * time.Millisecond)))
	if _, err = c.WriteTo(packet, &net.IPAddr{IP: net.ParseIP(remote)}); err != nil {
		return false
	}
	var buf [1500]byte
	n, src, err := c.ReadFrom(buf[:])
	if err != nil || src.String() != remote {
		return false
	}
	reply, err := icmp.ParseMessage(1, buf[:n])
	if err != nil || reply.Type != ipv4.ICMPTypeEchoReply {
		return false
	}
	echo, ok := reply.Body.(*icmp.Echo)
	return ok && echo.ID == slot && bytes.Equal(echo.Data, payload)
}

// Reuse the two independent networks enrolled by multiple(). Operate only
// on the disposable VM after the single-network TUN has been released.
func sharedAdapter() {
	const root, guest, dev = "/A", "/clients", "norain-multi"
	for _, d := range []string{root, guest} {
		cli(d, "networks", "start", "-loopback", "-family", "4")
	}
	cmd := exec.Command("/norain3", "-dir", root, "networks", "tun", "-map", "Red=8", "-map", "Blue=27", "-apply")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	must(cmd.Start())
	await(func() bool {
		if absent(dev) {
			return false
		}
		out := ip("addr", "show", "dev", dev)
		return strings.Contains(out, "198.19.8.1/24") && strings.Contains(out, "198.19.27.1/24")
	}, "both real shared adapter addresses")
	nic, err := net.InterfaceByName(dev)
	must(err)
	await(func() bool { return guestEcho(8) }, "Red through host TUN")
	await(func() bool { return guestEcho(27) }, "Blue through host TUN")
	fmt.Println("PASS shared TUN real kernel echo on Red=8 and Blue=27 with overlapping 10.66.0.2 peers")
	cli(root, "-network", "Red", "stop")
	await(func() bool { return guestEcho(27) }, "Blue after Red shutdown")
	still, err := net.InterfaceByName(dev)
	must(err)
	require(nic.Index == still.Index, "stopping Red replaced the TUN")
	var rows []struct {
		Name   string
		Slot   int
		Online bool
	}
	must(json.Unmarshal([]byte(cli(root, "networks", "list", "-json")), &rows))
	var red, blue bool
	for _, r := range rows {
		red = red || r.Name == "Red" && r.Slot == 8 && !r.Online
		blue = blue || r.Name == "Blue" && r.Slot == 27 && r.Online
	}
	require(red && blue, "slot changed after partial shutdown")
	invoke("保留", "/norain3", "-dir", root, "networks", "tun", "-map", "Blue=8")
	for _, d := range []string{root, guest} {
		cli(d, "networks", "stop")
	}
	await(func() bool { return absent(dev) }, "shared adapter release")
	must(cmd.Wait())
	fmt.Println("PASS unchanged ifindex after partial stop, persisted slot 27, blocked reuse of 8, released after final stop")
}
