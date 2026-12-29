package resourceguard

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// 3.0.0 and 3.0.1 put all captures in table 40663, after checking it was
// empty. Local/broadcast/connected routes live in the local or main tables.
const legacyTable = 40663

func captureRoutes(dev legacyAdapter, tagged bool) ([]netip.Prefix, error) {
	dump := func(kind int) ([]syscall.NetlinkMessage, error) {
		raw, err := syscall.NetlinkRIB(kind, unix.AF_UNSPEC)
		if err != nil {
			return nil, err
		}
		return syscall.ParseNetlinkMessage(raw)
	}
	routes, err := dump(unix.RTM_GETROUTE)
	if err != nil {
		return nil, err
	}
	rules, err := dump(unix.RTM_GETRULE)
	if err != nil {
		return nil, err
	}
	return linuxCapture(dev.index, routes, rules, tagged)
}

// A separate random tag is assigned to every new route and policy rule.
// Legacy iproute2 supplied BOOT on routes and may omit the rule tag.
func captureProtocol(protocol byte, tagged, rule bool) bool {
	if tagged {
		return protocol >= 200 && protocol <= 249
	}
	return protocol == unix.RTPROT_BOOT || rule && protocol == unix.RTPROT_UNSPEC
}

func linuxCapture(index int, routes, rules []syscall.NetlinkMessage, tagged bool) ([]netip.Prefix, error) {
	var ranges []netip.Prefix
	// A partial rule installation does not establish the intended scope.
	// All three fixed rules must occur once per captured address family.
	type ruleSet struct {
		main, physical, capture bool
	}
	families := map[byte]ruleSet{}
	for _, m := range routes {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, unix.EINTR
		}
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		h := m.Data
		if len(h) < unix.SizeofRtMsg {
			return nil, unix.EINVAL
		}
		if h[0] != unix.AF_INET && h[0] != unix.AF_INET6 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return nil, err
		}
		var ip netip.Addr
		table, oif := int(h[4]), 0
		extra := false
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_TABLE, unix.RTA_OIF:
				if len(a.Value) != 4 {
					return nil, unix.EINVAL
				}
				n := int(binary.NativeEndian.Uint32(a.Value))
				if a.Attr.Type == unix.RTA_TABLE {
					table = n
				} else {
					oif = n
				}
			case unix.RTA_DST:
				ip, _ = netip.AddrFromSlice(a.Value)
			case unix.RTA_CACHEINFO, unix.RTA_PRIORITY, unix.RTA_PREF, unix.RTA_PAD:
			default:
				extra = true
			}
		}
		if table != legacyTable {
			continue
		}
		if extra || oif != index || !ip.IsValid() || ip.Is4() != (h[0] == unix.AF_INET) ||
			h[2] != 0 || h[3] != 0 || !captureProtocol(h[5], tagged, false) || h[7] != unix.RTN_UNICAST ||
			(ip.Is4() && h[6] != unix.RT_SCOPE_LINK) || (!ip.Is4() && h[6] != unix.RT_SCOPE_UNIVERSE) ||
			binary.NativeEndian.Uint32(h[8:]) != 0 {
			return nil, errLegacy
		}
		families[h[0]] = ruleSet{}
		ranges = append(ranges, netip.PrefixFrom(ip, int(h[1])))
	}
	var physical string
	for _, m := range rules {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, unix.EINTR
		}
		if m.Header.Type != unix.RTM_NEWRULE {
			continue
		}
		h := m.Data
		if len(h) < unix.SizeofRtMsg {
			return nil, unix.EINVAL
		}
		if h[0] != unix.AF_INET && h[0] != unix.AF_INET6 {
			continue
		}
		// fib_rule_hdr and rtmsg have the same 12-byte attribute offset.
		m.Header.Type = unix.RTM_NEWROUTE
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return nil, err
		}
		table, priority := int(h[4]), 0
		var iif, oif string
		suppress, extra := uint32(0xffffffff), false
		var protocol byte
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.FRA_TABLE, unix.FRA_PRIORITY, unix.FRA_SUPPRESS_PREFIXLEN:
				if len(a.Value) != 4 {
					return nil, unix.EINVAL
				}
				n := binary.NativeEndian.Uint32(a.Value)
				switch a.Attr.Type {
				case unix.FRA_TABLE:
					table = int(n)
				case unix.FRA_PRIORITY:
					priority = int(n)
				default:
					suppress = n
				}
			case unix.FRA_IIFNAME:
				iif = string(bytes.TrimRight(a.Value, "\x00"))
			case unix.FRA_OIFNAME:
				oif = string(bytes.TrimRight(a.Value, "\x00"))
			case unix.FRA_PROTOCOL:
				if len(a.Value) != 1 {
					return nil, unix.EINVAL
				}
				protocol = a.Value[0]
			case unix.FRA_PAD:
			default:
				extra = true
			}
		}
		state, wanted := families[h[0]]
		if table != legacyTable && (!wanted || priority != 17400 && priority != 17401 && priority != 17999) {
			continue
		}
		if !wanted || extra || !captureProtocol(protocol, tagged, true) ||
			h[1] != 0 || h[2] != 0 || h[3] != 0 ||
			h[7] != unix.FR_ACT_TO_TBL || binary.NativeEndian.Uint32(h[8:]) != 0 {
			return nil, errLegacy
		}
		switch priority {
		case 17400:
			if state.main || table != unix.RT_TABLE_MAIN || suppress != 0 || iif != "" || oif != "" {
				return nil, errLegacy
			}
			state.main = true
		case 17401:
			if state.physical || table != unix.RT_TABLE_MAIN || suppress != 0xffffffff || iif != "" ||
				oif == "" || oif == "lo" || physical != "" && physical != oif {
				return nil, errLegacy
			}
			physical, state.physical = oif, true
		case 17999:
			if state.capture || table != legacyTable || suppress != 0xffffffff || iif != "lo" || oif != "" {
				return nil, errLegacy
			}
			state.capture = true
		default:
			return nil, errLegacy
		}
		families[h[0]] = state
	}
	for _, state := range families {
		if !state.main || !state.physical || !state.capture {
			return nil, errLegacy
		}
	}
	return ranges, nil
}
