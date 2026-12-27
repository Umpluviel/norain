package desktop

import (
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/routing"
)

const defaultInterface = "默认选路（跟随系统）"

type interfaceChoice struct{ Name, Label string }

func interfaceLabel(name string) string {
	if name == "" {
		return defaultInterface
	}
	return name
}

// Enumeration reads adapter metadata only; it never changes network settings.
func outboundInterfaces(selected string) []interfaceChoice {
	list := []interfaceChoice{{Label: defaultInterface}}
	ifaces, _ := net.Interfaces()
	sort.Slice(ifaces, func(i, j int) bool { return ifaces[i].Name < ifaces[j].Name })
	found := selected == ""
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ips []string
		for _, addr := range addresses {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				ips = append(ips, ip.String())
			}
		}
		if len(ips) == 0 {
			continue
		}
		list = append(list, interfaceChoice{iface.Name, iface.Name + " · " + strings.Join(ips, ", ")})
		found = found || selected == iface.Name
	}
	if !found {
		list = append(list, interfaceChoice{selected, selected + " · 不可用，请重新选择"})
	}
	return list
}

// LaunchOptions prefill the UI. They do not connect, save peers or start jobs.
type LaunchOptions struct{ OutboundInterface, PublicPeer, Listen string }

func RunWithOptions(home, config string, options LaunchOptions) error {
	f, err := launchInput(home, config, options)
	if err != nil {
		return err
	}
	return runDesktop(f)
}

func launchInput(home, config string, options LaunchOptions) (input, error) {
	f := initial(home, config)
	f.OutboundInterface = options.OutboundInterface
	if err := nrp.ValidateOutboundInterface(f.OutboundInterface); err != nil {
		return f, err
	}
	if options.PublicPeer != "" {
		a, err := validLocator(options.PublicPeer)
		if err != nil || net.ParseIP(a.Host) == nil || !routing.PublicTarget(net.JoinHostPort(a.Host, strconv.Itoa(a.Port))) {
			return f, errors.New("PUBLIC_EXIT_ADDRESS_REQUIRED")
		}
		f.Locator, f.Endpoint, f.Peer, f.Allow = options.PublicPeer, a.Device, a.Device, "public"
	}
	if options.Listen != "" {
		if _, err := port(options.Listen); err != nil {
			return f, err
		}
		f.Listen = options.Listen
	}
	return f, nil
}
