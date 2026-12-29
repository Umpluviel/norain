package proxy

import (
	"net/netip"
	"strconv"
	"strings"

	"norain.local/norain/internal/identity"
)

// Only accept the shape that meshRule emits in iptables-save format.
// Never turn arbitrary text from a firewall listing into a delete command.
type virtualPort struct {
	src   netip.Addr
	proto string
	port  uint16
}

func staleMeshRules(text, iface string, local netip.Addr) []virtualPort {
	if !identity.Subnet.Contains(local) || iface == "" {
		return nil
	}
	var found []virtualPort
	for _, line := range strings.Split(text, "\n") {
		words := strings.Fields(line)
		if len(words) != 20 || words[0] != "-A" || words[1] != "INPUT" || words[2] != "-s" || words[4] != "-d" || words[5] != local.String()+"/32" || words[6] != "-i" || words[7] != iface || words[8] != "-p" || (words[9] != "tcp" && words[9] != "udp") || words[10] != "-m" || words[11] != words[9] || words[12] != "--dport" || words[14] != "-m" || words[15] != "comment" || words[16] != "--comment" || words[18] != "-j" || words[19] != "ACCEPT" {
			continue
		}
		mark := "norain3:" + iface
		if words[17] != mark && words[17] != "\""+mark+"\"" {
			continue
		}
		source, err := netip.ParsePrefix(words[3])
		if err != nil || source.Bits() != 32 || source.Addr() == local || !identity.Subnet.Contains(source.Addr()) {
			continue
		}
		n, err := strconv.ParseUint(words[13], 10, 16)
		if err != nil || n == 0 {
			continue
		}
		found = append(found, virtualPort{source.Addr(), words[9], uint16(n)})
	}
	return found
}
