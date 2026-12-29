package proxy

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func (c routeClaim) valid() bool {
	if (c.Family != 4 && c.Family != 6) || c.Protocol < 200 || c.Protocol > 249 ||
		c.Index != 0 || c.Metric != 0 || c.Gateway.IsValid() || c.Pref < 17400 || c.Pref > 17999 {
		return false
	}
	switch c.Selector {
	case "main":
		return c.Pref == 17400 && c.OIF == "" && !c.Host.IsValid()
	case "physical":
		return c.Pref == 17401 && !c.Host.IsValid() && len(c.OIF) > 0 && len(c.OIF) < unix.IFNAMSIZ && !strings.ContainsAny(c.OIF, "\x00\r\n/")
	case "from", "to":
		return c.Pref >= 17402 && c.Pref <= 17998 && (c.Pref != 17998 || c.Selector == "to") && c.OIF == "" && c.hostValid()
	case "capture":
		return c.Pref == 17999 && c.OIF == "" && !c.Host.IsValid()
	}
	return false
}

func (c routeClaim) args(add bool) []string {
	op := "del"
	if add {
		op = "add"
	}
	a := []string{"ip", "-" + strconv.Itoa(c.Family), "rule", op, "pref", strconv.Itoa(c.Pref), "protocol", strconv.Itoa(c.Protocol)}
	switch c.Selector {
	case "main":
		return append(a, "lookup", "main", "suppress_prefixlength", "0")
	case "physical":
		return append(a, "oif", c.OIF, "lookup", "main")
	case "capture":
		return append(a, "iif", "lo", "lookup", "40663")
	default:
		return append(a, c.Selector, c.Host.String(), "lookup", "main")
	}
}

// Inspect the kernel's typed selectors instead of localized "ip rule show"
// output. A rule at the same preference with a different tag or any extra
// match (e.g. fwmark) cannot be claimed by Norain.
func probeRoute(c routeClaim) (bool, error) {
	family := unix.AF_INET
	if c.Family == 6 {
		family = unix.AF_INET6
	}
	raw, err := syscall.NetlinkRIB(unix.RTM_GETRULE, family)
	if err != nil {
		return false, err
	}
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return false, err
	}
	found := false
	for _, m := range msgs {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return false, unix.EINTR
		}
		if m.Header.Type != unix.RTM_NEWRULE {
			continue
		}
		if len(m.Data) < unix.SizeofRtMsg {
			return false, unix.EINVAL
		}
		if int(m.Data[0]) != family {
			continue
		}
		// fib_rule_hdr and rtmsg both precede the attribute list by 12 bytes.
		m.Header.Type = unix.RTM_NEWROUTE
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return false, err
		}
		same, err := matchesRule(c, m.Data[:unix.SizeofRtMsg], attrs)
		if err != nil {
			return false, err
		}
		if found && same {
			return false, errRouteOwnership
		}
		found = found || same
	}
	return found, nil
}

func matchesRule(c routeClaim, h []byte, attrs []syscall.NetlinkRouteAttr) (bool, error) {
	var prio, tag int
	var src, dst netip.Addr
	var iif, oif string
	table, suppress := int(h[4]), uint32(0xffffffff)
	extra := h[3] != 0 || h[7] != unix.FR_ACT_TO_TBL || binary.NativeEndian.Uint32(h[8:]) != 0
	for _, a := range attrs {
		v := a.Value
		switch a.Attr.Type {
		case unix.FRA_TABLE, unix.FRA_PRIORITY, unix.FRA_SUPPRESS_PREFIXLEN:
			if len(v) != 4 {
				return false, unix.EINVAL
			}
			n := binary.NativeEndian.Uint32(v)
			switch a.Attr.Type {
			case unix.FRA_TABLE:
				table = int(n)
			case unix.FRA_PRIORITY:
				prio = int(n)
			case unix.FRA_SUPPRESS_PREFIXLEN:
				suppress = n
			}
		case unix.FRA_PROTOCOL:
			if len(v) != 1 {
				return false, unix.EINVAL
			}
			tag = int(v[0])
		case unix.FRA_DST, unix.FRA_SRC:
			ip, ok := netip.AddrFromSlice(v)
			if !ok {
				return false, unix.EINVAL
			}
			if a.Attr.Type == unix.FRA_SRC {
				src = ip
			} else {
				dst = ip
			}
		case unix.FRA_IIFNAME:
			iif = string(bytes.TrimRight(v, "\x00"))
		case unix.FRA_OIFNAME:
			oif = string(bytes.TrimRight(v, "\x00"))
		case unix.FRA_PAD:
		default:
			extra = true
		}
	}
	if prio != c.Pref {
		return false, nil
	}
	// Dynamic host exceptions intentionally share the same preference.
	if prio == 17998 && dst != c.Host {
		return false, nil
	}
	wantTable := unix.RT_TABLE_MAIN
	wantSuppress := uint32(0xffffffff)
	var wantSrc, wantDst netip.Addr
	var wantIIF string
	switch c.Selector {
	case "main":
		wantSuppress = 0
	case "capture":
		wantIIF = "lo"
		wantTable = 40663
	case "from":
		wantSrc = c.Host
	case "to":
		wantDst = c.Host
	}
	if extra || tag != c.Protocol || table != wantTable || suppress != wantSuppress || iif != wantIIF || oif != c.OIF ||
		src != wantSrc || dst != wantDst || int(h[1]) != wantDst.BitLen() || int(h[2]) != wantSrc.BitLen() {
		return false, errRouteOwnership
	}
	return true, nil
}
