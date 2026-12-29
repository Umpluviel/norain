package resourceguard

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Run only inside the disposable guest. Keep the ordinary suite independent
// of the host network and of privileged user management.
func TestLinuxGuestResourceIsolation(t *testing.T) {
	if os.Getenv("NORAIN_RESOURCE_GUEST") != "1" || os.Getuid() != 0 {
		t.Skip("requires isolated Linux test guest")
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !slices.Contains(strings.Fields(string(cmdline)), "norain.guest=resourceguard") {
		t.Fatal("missing disposable guest marker")
	}
	if _, err := AcquireSystem("lo"); !errors.Is(err, ErrBusy) {
		t.Fatalf("failed to block existing loopback: %v", err)
	}
	lease, err := AcquireSystem("norainGuest")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if _, err := AcquireSystem("OtherTun"); !errors.Is(err, ErrBusy) {
		t.Fatal("system network was acquired twice")
	}
	if err := CheckProxy([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}); err != nil {
		t.Fatal(err)
	}
	key := isolatedKey()
	l, err := acquire(key, "first", noConflict)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sub := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLeaseAcrossProfiles$")
	sub.Env = []string{"NORAIN_TEST_RESOURCE_KEY=" + key}
	sub.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if out, err := sub.CombinedOutput(); err != nil {
		t.Fatalf("cross-UID isolation: %v %s", err, out)
	}
	verifyGuestCapture(t)
}

func TestLinuxRouteFormat(t *testing.T) {
	route := func(family, bits byte, ip []byte) syscall.NetlinkMessage {
		raw := make([]byte, unix.SizeofRtMsg+4+len(ip))
		raw[0], raw[1] = family, bits
		attr := raw[unix.SizeofRtMsg:]
		binary.NativeEndian.PutUint16(attr, uint16(len(attr)))
		binary.NativeEndian.PutUint16(attr[2:], unix.RTA_DST)
		copy(attr[4:], ip)
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE}, Data: raw}
	}
	msgs := []syscall.NetlinkMessage{
		route(unix.AF_INET, 24, []byte{10, 66, 0, 2}),
		route(unix.AF_INET6, 128, proxyIP.AsSlice()),
	}
	got, err := linuxPrefixes(msgs)
	want := []netip.Prefix{netip.MustParsePrefix("10.66.0.0/24"), netip.PrefixFrom(proxyIP, 128)}
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
	msgs[0].Header.Flags = unix.NLM_F_DUMP_INTR
	if _, err := linuxPrefixes(msgs); !errors.Is(err, unix.EINTR) {
		t.Fatal(err)
	}
	msgs[0].Header.Flags = 0
	msgs[0].Data = msgs[0].Data[:3]
	if _, err := linuxPrefixes(msgs); !errors.Is(err, unix.EINVAL) {
		t.Fatal(err)
	}
}
