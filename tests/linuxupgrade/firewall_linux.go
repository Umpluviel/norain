//go:build linux && upgradeguest

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Use the kernel's nftables interface directly in the diskless guest. The
// fixture has no userspace nft binary. The chain has no hook and the marker
// rule has no verdict, so neither can affect any packet. No cleanup is needed
// since the entire VM is discarded.
func firewallCheck(version string) func() {
	if _, err := os.Stat("/nf_tables.ko"); os.IsNotExist(err) {
		fmt.Println("FIREWALL", version, "skipped (supply -nft)")
		return func() {}
	}
	require(os.Getpid() == 1 && os.Getenv("NORAIN_DISPOSABLE") == "1", "unexpected guest")
	must(unix.InitModule(read("/nf_tables.ko"), ""))
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	must(err)
	must(unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}))
	const (
		subsystem = unix.NFNL_SUBSYS_NFTABLES << 8
		create    = unix.NLM_F_CREATE | unix.NLM_F_ACK
		table     = "unrelated_filter"
		chain     = "unrelated_app"
		marker    = "before_upgrade"
	)
	// Headers and attributes use native endian. Only nfgenmsg.res_id and
	// the generation counter returned by the kernel are network endian.
	msg := func(seq uint32, kind, flags uint16, attrs ...[]byte) []byte {
		b := make([]byte, unix.NLMSG_HDRLEN+4)
		binary.NativeEndian.PutUint16(b[4:], kind)
		binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|flags)
		binary.NativeEndian.PutUint32(b[8:], seq)
		if kind < subsystem {
			binary.BigEndian.PutUint16(b[18:], unix.NFNL_SUBSYS_NFTABLES)
		} else if kind != subsystem|unix.NFT_MSG_GETGEN {
			b[16] = unix.NFPROTO_INET
		}
		for _, a := range attrs {
			b = append(b, a...)
		}
		binary.NativeEndian.PutUint32(b, uint32(len(b)))
		return b
	}
	attr := func(kind uint16, value string) []byte {
		size := unix.NLA_HDRLEN + len(value) + 1
		b := make([]byte, (size+3)&^3)
		binary.NativeEndian.PutUint16(b, uint16(size))
		binary.NativeEndian.PutUint16(b[2:], kind)
		copy(b[unix.NLA_HDRLEN:], value)
		return b
	}
	send := func(data ...[]byte) {
		must(unix.Sendto(fd, bytes.Join(data, nil), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}))
	}
	receive := func() []syscall.NetlinkMessage {
		var b [8192]byte
		n, _, err := unix.Recvfrom(fd, b[:], 0)
		must(err)
		messages, err := syscall.ParseNetlinkMessage(b[:n])
		must(err)
		for _, m := range messages {
			if m.Header.Type == unix.NLMSG_ERROR {
				if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
					panic(fmt.Errorf("nftables seq %d: %w", m.Header.Seq, syscall.Errno(-code)))
				}
			}
		}
		return messages
	}
	send(msg(1, unix.NFNL_MSG_BATCH_BEGIN, 0),
		msg(2, subsystem|unix.NFT_MSG_NEWTABLE, create, attr(unix.NFTA_TABLE_NAME, table)),
		msg(3, subsystem|unix.NFT_MSG_NEWCHAIN, create, attr(unix.NFTA_CHAIN_TABLE, table), attr(unix.NFTA_CHAIN_NAME, chain)),
		msg(4, subsystem|unix.NFT_MSG_NEWRULE, create|unix.NLM_F_APPEND, attr(unix.NFTA_RULE_TABLE, table), attr(unix.NFTA_RULE_CHAIN, chain), attr(unix.NFTA_RULE_USERDATA, marker)),
		msg(5, unix.NFNL_MSG_BATCH_END, 0))
	for ack := 0; ack < 3; {
		for _, m := range receive() {
			require(m.Header.Type == unix.NLMSG_ERROR, "missing nftables acknowledgement")
			ack++
		}
	}
	generation := func() uint32 {
		send(msg(6, subsystem|unix.NFT_MSG_GETGEN, 0))
		m := receive()[0]
		require(m.Header.Type == subsystem|unix.NFT_MSG_NEWGEN && len(m.Data) >= 12 && binary.NativeEndian.Uint16(m.Data[6:]) == unix.NFTA_GEN_ID, "missing nftables generation")
		return binary.BigEndian.Uint32(m.Data[8:])
	}
	initial := generation()
	fmt.Println("FIREWALL", version, "nftables generation", initial)
	return func() {
		require(initial == generation(), "firewall rules were modified")
		send(msg(7, subsystem|unix.NFT_MSG_GETRULE, unix.NLM_F_DUMP))
		found := false
		for {
			for _, m := range receive() {
				if m.Header.Type == unix.NLMSG_DONE {
					require(found, "unrelated firewall rule missing")
					return
				}
				if m.Header.Type == subsystem|unix.NFT_MSG_NEWRULE && bytes.Contains(m.Data, []byte(marker)) {
					found = true
				}
			}
		}
	}
}
