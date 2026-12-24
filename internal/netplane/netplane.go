package netplane

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"
)

type Capabilities struct {
	Platform         string   `json:"platform"`
	Privileged       bool     `json:"privileged"`
	TUNBackend       string   `json:"tun_backend"`
	TUNAvailable     bool     `json:"tun_available"`
	FirewallBackend  string   `json:"firewall_backend"`
	RouteTool        string   `json:"route_tool"`
	ActiveSubnets    []string `json:"active_subnets"`
	RequiresApproval bool     `json:"requires_approval"`
}

type ConflictReport struct {
	CIDR      string    `json:"cidr"`
	Conflict  bool      `json:"conflict"`
	Overlaps  []string  `json:"overlaps"`
	CheckedAt time.Time `json:"checked_at"`
}

type ActionStep struct {
	Kind    string   `json:"kind"` // tun, route, dns, firewall
	Owner   string   `json:"owner"`
	Command []string `json:"command"`
}

type DNSSnapshot struct {
	Mode    string   `json:"mode"` // "dhcp" or "static"
	Servers []string `json:"servers,omitempty"`
}

type TransactionPlan struct {
	OperationID            string         `json:"operation_id"`
	InstanceID             string         `json:"instance_id"`
	CIDR                   string         `json:"cidr"`
	DryRun                 bool           `json:"dry_run"`
	ApplySteps             []ActionStep   `json:"apply_steps"`
	Rollback               []ActionStep   `json:"rollback_steps"`
	DNSSnapshot            *DNSSnapshot   `json:"dns_snapshot,omitempty"`
	DNSRollbackUnavailable string         `json:"dns_rollback_unavailable,omitempty"`
	Conflict               ConflictReport `json:"conflict"`
	CreatedAt              time.Time      `json:"created_at"`
}

func activePrefixes() ([]netip.Prefix, []string) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, nil
	}
	var pfxs []netip.Prefix
	var strs []string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		ones, _ := ipNet.Mask.Size()
		p := netip.PrefixFrom(addr, ones).Masked()
		pfxs = append(pfxs, p)
		strs = append(strs, p.String())
	}
	return pfxs, strs
}

// CheckCIDRConflict verifies a proposed virtual mesh pool does not overlap active OS interfaces.
func CheckCIDRConflict(cidr string) (ConflictReport, error) {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ConflictReport{}, errors.New("INVALID_ARGUMENT")
	}
	pfx = pfx.Masked()
	existing, _ := activePrefixes()
	var overlaps []string
	for _, e := range existing {
		if e.Overlaps(pfx) {
			overlaps = append(overlaps, e.String())
		}
	}
	return ConflictReport{
		CIDR:      pfx.String(),
		Conflict:  len(overlaps) > 0,
		Overlaps:  overlaps,
		CheckedAt: time.Now().UTC(),
	}, nil
}

// Inspect returns read-only OS network plane capabilities without making any system changes.
func Inspect() Capabilities {
	_, subnets := activePrefixes()
	cap := inspectOS()
	cap.Platform = runtime.GOOS + "/" + runtime.GOARCH
	cap.ActiveSubnets = subnets
	cap.RequiresApproval = true
	return cap
}

// Plan builds an idempotent, ownership-tagged apply + rollback plan for TUN/route/firewall.
func Plan(instanceID, opID, cidr, dnsServer string) (TransactionPlan, error) {
	return PlanWithDNSSnapshot(instanceID, opID, cidr, dnsServer, nil)
}

// PlanWithDNSSnapshot previews DNS rollback only when the platform can restore
// the prior state. DNSRollbackUnavailable explains a missing rollback step.
func PlanWithDNSSnapshot(instanceID, opID, cidr, dnsServer string, priorDNS *DNSSnapshot) (TransactionPlan, error) {
	if instanceID == "" {
		instanceID = "default"
	}
	if opID == "" {
		opID = "np-" + time.Now().UTC().Format("150405")
	}
	conflict, err := CheckCIDRConflict(cidr)
	if err != nil {
		return TransactionPlan{}, err
	}
	return buildTransactionPlan(instanceID, opID, cidr, dnsServer, priorDNS, conflict), nil
}

// Keep command generation independent of the host's network interfaces.
func buildTransactionPlan(instanceID, opID, cidr, dnsServer string, priorDNS *DNSSnapshot, conflict ConflictReport) TransactionPlan {
	var snapCopy *DNSSnapshot
	if priorDNS != nil {
		cp := DNSSnapshot{
			Mode:    priorDNS.Mode,
			Servers: append([]string(nil), priorDNS.Servers...),
		}
		snapCopy = &cp
	}
	applySteps, rollbackSteps := buildOSPlan(instanceID, cidr, dnsServer, snapCopy)
	var unavailable string
	if dnsServer != "" && !slices.ContainsFunc(rollbackSteps, func(step ActionStep) bool { return step.Kind == "dns" }) {
		unavailable = "MISSING_DNS_SNAPSHOT"
		if snapCopy != nil {
			unavailable = "INVALID_DNS_SNAPSHOT"
			snapCopy = nil
		}
	}
	return TransactionPlan{
		OperationID:            opID,
		InstanceID:             instanceID,
		CIDR:                   conflict.CIDR,
		DryRun:                 true,
		ApplySteps:             applySteps,
		Rollback:               rollbackSteps,
		DNSSnapshot:            snapCopy,
		DNSRollbackUnavailable: unavailable,
		Conflict:               conflict,
		CreatedAt:              time.Now().UTC(),
	}
}

// LoadSnapshot reads a previously saved pre-apply transaction plan snapshot.
func LoadSnapshot(homeDir string) (TransactionPlan, error) {
	if homeDir == "" {
		return TransactionPlan{}, errors.New("INVALID_ARGUMENT")
	}
	b, err := os.ReadFile(filepath.Join(homeDir, "netplane-snapshot.json"))
	if err != nil {
		return TransactionPlan{}, err
	}
	var plan TransactionPlan
	if err := json.Unmarshal(b, &plan); err != nil {
		return TransactionPlan{}, err
	}
	return plan, nil
}

// SaveSnapshot records the pre-apply transaction plan for crash recovery and clean rollback.
func SaveSnapshot(homeDir string, plan TransactionPlan) error {
	if homeDir == "" {
		return errors.New("INVALID_ARGUMENT")
	}
	if err := os.MkdirAll(homeDir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(homeDir, "netplane-snapshot.json"), b, 0600)
}
