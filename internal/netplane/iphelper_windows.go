//go:build windows

package netplane

import (
	"errors"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")

// The IP Helper setters return a status code, not GetLastError. Resolve each
// optional export explicitly so older systems return errors rather than panic.
func callIP(name string, p unsafe.Pointer) error {
	proc := ipHelper.NewProc(name)
	if err := proc.Find(); err != nil {
		return err
	}
	code, _, _ := proc.Call(uintptr(p))
	if code != 0 {
		return syscall.Errno(code)
	}
	return nil
}

func rawIP(a netip.Addr) windows.RawSockaddrInet {
	var raw windows.RawSockaddrInet
	raw.Family = winFamily(a)
	if a.Is4() {
		(*windows.RawSockaddrInet4)(unsafe.Pointer(&raw)).Addr = a.As4()
	} else {
		(*windows.RawSockaddrInet6)(unsafe.Pointer(&raw)).Addr = a.As16()
	}
	return raw
}

func (d *wintunNative) address(k winSetting) windows.MibUnicastIpAddressRow {
	raw := rawIP(k.prefix.Addr())
	return windows.MibUnicastIpAddressRow{InterfaceLuid: d.luid,
		Address: *(*windows.RawSockaddrInet6)(unsafe.Pointer(&raw)), PrefixOrigin: 1, SuffixOrigin: 1,
		ValidLifetime: ^uint32(0), PreferredLifetime: ^uint32(0), OnLinkPrefixLength: uint8(k.prefix.Bits())}
}

func (d *wintunNative) route(k winSetting) windows.MibIpForwardRow2 {
	return windows.MibIpForwardRow2{InterfaceLuid: d.luid, DestinationPrefix: windows.IpAddressPrefix{
		Prefix: rawIP(k.prefix.Addr()), PrefixLength: uint8(k.prefix.Bits())},
		NextHop: windows.RawSockaddrInet{Family: k.family}, ValidLifetime: ^uint32(0), PreferredLifetime: ^uint32(0),
		Protocol: windows.MIB_IPPROTO_NETMGMT}
}

func (d *wintunNative) get(k winSetting) (winValue, error) {
	switch k.kind {
	case "interface":
		row := windows.MibIpInterfaceRow{InterfaceLuid: d.luid, Family: k.family}
		if err := windows.GetIpInterfaceEntry(&row); err != nil {
			return winValue{}, err
		}
		return winValue{present: true, mtu: row.NlMtu, auto: row.UseAutomaticMetric, metric: row.Metric}, nil
	case "dns":
		servers, err := d.dns(k.family, nil)
		return winValue{present: true, dns: servers}, err
	case "address":
		row := d.address(k)
		err := windows.GetUnicastIpAddressEntry(&row)
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			return winValue{}, nil
		}
		if err == nil && row.OnLinkPrefixLength != uint8(k.prefix.Bits()) {
			return winValue{}, errors.New("address prefix changed")
		}
		return winValue{present: true}, err
	case "route":
		row := d.route(k)
		err := windows.GetIpForwardEntry2(&row)
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			return winValue{}, nil
		}
		if err == nil && row.Protocol != windows.MIB_IPPROTO_NETMGMT {
			return winValue{}, errors.New("route owner changed")
		}
		return winValue{present: true, metric: row.Metric}, err
	}
	return winValue{}, errors.New("unknown Windows setting")
}

func (d *wintunNative) set(k winSetting, v winValue) error {
	switch k.kind {
	case "interface":
		row := windows.MibIpInterfaceRow{InterfaceLuid: d.luid, Family: k.family}
		if err := windows.GetIpInterfaceEntry(&row); err != nil {
			return err
		}
		row.NlMtu, row.UseAutomaticMetric, row.Metric = v.mtu, v.auto, v.metric
		if k.family == windows.AF_INET {
			row.SitePrefixLength = 0
		}
		return callIP("SetIpInterfaceEntry", unsafe.Pointer(&row))
	case "dns":
		_, err := d.dns(k.family, &v.dns)
		return err
	case "address":
		row := d.address(k)
		if v.present {
			return callIP("CreateUnicastIpAddressEntry", unsafe.Pointer(&row))
		}
		return callIP("DeleteUnicastIpAddressEntry", unsafe.Pointer(&row))
	case "route":
		row := d.route(k)
		if v.present {
			return callIP("CreateIpForwardEntry2", unsafe.Pointer(&row))
		}
		return callIP("DeleteIpForwardEntry2", unsafe.Pointer(&row))
	}
	return errors.New("unknown Windows setting")
}

// DNS_INTERFACE_SETTINGS_VERSION1. On Windows amd64 GUID by value is passed
// indirectly. OpenWindowsTUN rejects other architectures before loading.
type winDNSSettings struct {
	version                                            uint32
	flags                                              uint64
	domain, servers, search                            *uint16
	registration, registerAdapter, llmnr, queryAdapter uint32
	profile                                            *uint16
}

func (d *wintunNative) dns(family uint16, servers *string) (string, error) {
	var guid windows.GUID
	toGUID := ipHelper.NewProc("ConvertInterfaceLuidToGuid")
	if err := toGUID.Find(); err != nil {
		return "", err
	}
	if code, _, _ := toGUID.Call(uintptr(unsafe.Pointer(&d.luid)), uintptr(unsafe.Pointer(&guid))); code != 0 {
		return "", syscall.Errno(code)
	}
	settings := winDNSSettings{version: 1}
	if family == windows.AF_INET6 {
		settings.flags = 1
	}
	op := ipHelper.NewProc("GetInterfaceDnsSettings")
	free := ipHelper.NewProc("FreeInterfaceDnsSettings")
	if servers != nil {
		op = ipHelper.NewProc("SetInterfaceDnsSettings")
		settings.flags |= 2 // DNS_SETTING_NAMESERVER only
		value, err := windows.UTF16PtrFromString(*servers)
		if err != nil {
			return "", err
		}
		settings.servers = value
	} else if err := free.Find(); err != nil {
		return "", err
	}
	if err := op.Find(); err != nil {
		return "", err
	}
	code, _, _ := op.Call(uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&settings)))
	if code != 0 {
		return "", syscall.Errno(code)
	}
	if servers != nil {
		return "", nil
	}
	defer free.Call(uintptr(unsafe.Pointer(&settings)))
	names := strings.FieldsFunc(windows.UTF16PtrToString(settings.servers), func(r rune) bool { return r == ',' || r == ' ' })
	for i, s := range names {
		ip, err := netip.ParseAddr(s)
		if err != nil || winFamily(ip) != family {
			return "", errors.New("invalid Windows DNS snapshot")
		}
		names[i] = ip.String()
	}
	return strings.Join(names, ","), nil
}
