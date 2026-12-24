package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/scan"
)

func runScanCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "scan", opts); err != nil {
		return nil, err
	}
	ports, err := scan.ParsePorts(opts["--ports"])
	if err != nil {
		return nil, err
	}
	timeout := scan.DefaultTimeout
	if opts["--timeout-ms"] != "" {
		ms, err := strconv.Atoi(opts["--timeout-ms"])
		if err != nil || ms < 50 || ms > 10000 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		timeout = time.Duration(ms) * time.Millisecond
	}

	// scan ports <HOST>
	if len(words) == 3 && words[1] == "ports" {
		host := words[2]
		isPublic := false
		if ip, err := netip.ParseAddr(host); err == nil {
			isPublic = !scan.IsPrivateOrLoopback(ip)
		} else if flags["--dry-run"] {
			isPublic = !strings.EqualFold(host, "localhost")
		} else if ips, err := net.LookupIP(host); err == nil && len(ips) > 0 {
			for _, ip := range ips {
				if addr, ok := netip.AddrFromSlice(ip); ok && !scan.IsPrivateOrLoopback(addr) {
					isPublic = true
				}
			}
		} else if !strings.EqualFold(host, "localhost") {
			isPublic = true
		}

		res := Result{
			"action":        "scan_ports",
			"host":          host,
			"ports_count":   len(ports),
			"public_target": isPublic,
		}
		if isPublic {
			res["legal_warning"] = scan.LegalWarning
		}
		if flags["--dry-run"] {
			res["applied"] = false
			res["network_io"] = false
			return res, nil
		}
		if isPublic && !flags["--allow-public"] {
			return nil, errors.New("PUBLIC_SCAN_WARNING")
		}
		if !flags["--yes"] {
			return nil, errors.New("CONFIRM_REQUIRED")
		}
		hits := scan.ScanPorts(context.Background(), host, ports, timeout)
		res["applied"] = true
		res["network_io"] = true
		res["open_ports"] = hits
		return res, nil
	}

	// scan lan --cidr <CIDR>
	if len(words) == 2 && words[1] == "lan" {
		cidr := opts["--cidr"]
		if cidr == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		addrs, hasPublic, err := scan.ExpandCIDR(cidr)
		if err != nil {
			return nil, err
		}
		res := Result{
			"action":        "scan_lan",
			"cidr":          cidr,
			"hosts_count":   len(addrs),
			"ports_count":   len(ports),
			"public_target": hasPublic,
		}
		if hasPublic {
			res["legal_warning"] = scan.LegalWarning
		}
		if flags["--dry-run"] {
			res["applied"] = false
			res["network_io"] = false
			return res, nil
		}
		if hasPublic && !flags["--allow-public"] {
			return nil, errors.New("PUBLIC_SCAN_WARNING")
		}
		if !flags["--yes"] {
			return nil, errors.New("CONFIRM_REQUIRED")
		}
		hosts := scan.ScanCIDR(context.Background(), addrs, ports, timeout)
		res["applied"] = true
		res["network_io"] = true
		res["discovered"] = hosts
		return res, nil
	}
	return nil, errors.New("INVALID_ARGUMENT")
}
