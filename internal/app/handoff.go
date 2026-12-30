package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/proxy"
)

var errHandoff = errors.New("无法核实原代理策略或成员身份，已拒绝自动恢复")
var errHandoffSuperseded = errors.New("当前代理设置已有变更，已保留用户选择")

// LegacyProxyRequest converts the live policy, not the provider's own
// ExitInterface. Both 3.0.0 and 3.0.1 accept full member IDs in use requests.
func LegacyProxyRequest(state Snapshot, roster identity.Roster, prefixes []netip.Prefix) (Request, error) {
	ip, err := netip.ParseAddr(state.IP)
	self, ok := roster.ByIP(ip)
	if err != nil || !ok || !state.System || state.Version != roster.Version || state.Device != self.Name ||
		state.Shared != roster.Shared() || state.Owner != roster.Members[0].Name || strings.EqualFold(state.PhysicalInterface, state.TunName) ||
		len(prefixes) == 0 || roster.Verify(roster.Owner()) != nil {
		return Request{}, errHandoff
	}
	q := Request{Action: "use", Interface: state.PhysicalInterface, PauseSystemProxy: state.SystemProxyPaused,
		Mode: state.Mode, Rules: state.Rules, Peer: "auto"}
	selected := fastest
	a := Runtime{r: roster, me: self}
	if !state.AutomaticExit {
		m, ok := a.memberByName(state.SelectedExit)
		if !ok || m.Name != state.SelectedExit {
			return Request{}, errHandoff
		}
		selected = m.ID()
		q.Peer = selected
	}
	switch state.Family {
	case "", "custom":
		// 3.0.0 never installed DNS, even with its four default /1 routes.
		// Explicit capture preserves that behavior in later versions.
		for _, prefix := range prefixes {
			q.Capture = append(q.Capture, prefix.String())
		}
	case "4", "6", "both":
		_, expected, _ := chooseCapture(state.Family, nil)
		if len(expected) != len(prefixes) {
			return Request{}, errHandoff
		}
		for _, p := range expected {
			if !slices.Contains(prefixes, p) {
				return Request{}, errHandoff
			}
		}
		q.Family = state.Family
	default:
		return Request{}, errHandoff
	}

	// The old snapshot holds the expanded text. Remove only the exact
	// generated default, otherwise applying use would append MATCH twice.
	switch q.Mode {
	case "enhanced":
		// A live rules edit stored the raw text in old snapshots. Both old
		// and new use trim the outside whitespace on the next application.
		q.Rules = strings.TrimSpace(q.Rules)
	case "global":
		if q.Rules != "MATCH,"+selected {
			return Request{}, errHandoff
		}
		q.Rules = ""
	case "include", "exclude":
		fallback := selected
		if q.Mode == "include" {
			fallback = proxy.Direct
		}
		q.Rules, ok = strings.CutSuffix(q.Rules, "\nMATCH,"+fallback)
		if !ok {
			return Request{}, errHandoff
		}
	}
	// Preserve formatting and comments. A name or virtual IP must never
	// authorize its next occupant when this request is replayed.
	lines := strings.Split(q.Rules, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		last := strings.LastIndexByte(line, ',')
		if last < 0 {
			return Request{}, errHandoff
		}
		action := strings.TrimSpace(line[last+1:])
		switch action {
		case proxy.Direct, proxy.Reject, "PROXY", fastest:
			continue
		}
		m, ok := a.memberByName(action)
		if !ok {
			return Request{}, errHandoff
		}
		lines[i] = line[:last+1] + strings.Replace(line[last+1:], action, m.ID(), 1)
	}
	q.Rules = strings.Join(lines, "\n")
	if err := validateHandoff(q, roster, self.ID()); err != nil {
		return Request{}, err
	}
	return q, nil
}

// ValidateHandoff validates the exact request for use by either binary.
// The upgrade coordinator additionally pins the signed roster fingerprint
// across the stop/replace/start interval.
func ValidateHandoff(q Request, roster identity.Roster) error {
	return validateHandoff(q, roster, "")
}

// CheckHandoffPreference recognizes only the exact file that the migration
// writer would have produced. Never adopt edits or unknown extension fields.
func CheckHandoffPreference(dir string, q Request, roster identity.Roster) error {
	if dir == "" {
		return errHandoff
	}
	path := filepath.Join(dir, proxySettingsFile)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errHandoffSuperseded
	}
	if q.Action == "restore-upgrade" {
		q.Action = "use"
	}
	if err := ValidateHandoff(q, roster); err != nil {
		return err
	}
	selected := q.Peer
	if selected == "auto" {
		selected = fastest
	}
	policy, _, err := proxyPolicy(q, selected, func(string) bool { return true })
	if err != nil {
		return errHandoff
	}
	a := Runtime{r: roster}
	p := proxyPreference{Enabled: true, Mode: q.Mode, Peer: q.Peer, Interface: q.Interface, Family: q.Family,
		Rules: q.Rules, Capture: q.Capture, PauseSystemProxy: q.PauseSystemProxy, RuleBindings: a.bindRules(policy, selected, nil)}
	// savePreference overlays a RawMessage map before identity.Write sorts
	// the keys. Reproduce it in memory to detect every non-migration edit.
	data, err := json.Marshal(p)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(data, &fields) != nil {
		return errHandoff
	}
	want, err := json.MarshalIndent(fields, "", "  ")
	if err != nil || int64(len(want)) != info.Size() {
		return errHandoffSuperseded
	}
	got, err := identity.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		return errHandoffSuperseded
	}
	return nil
}

func validateHandoff(q Request, roster identity.Roster, self string) error {
	if q.Action != "use" || q.Name != "" || q.ID != "" || q.Folder != "" || q.Label != "" || q.Port != 0 ||
		len(q.Paths) != 0 || len(q.Allow) != 0 || q.Public != (proxy.Public{}) ||
		strings.TrimSpace(q.Interface) == "" || strings.IndexFunc(q.Interface, unicode.IsControl) != -1 ||
		roster.Verify(roster.Owner()) != nil || q.Mode == "global" && q.Rules != "" {
		return errHandoff
	}
	capture, err := proxyCapture(q)
	if err != nil || len(capture) == 0 && q.Family != "4" && q.Family != "6" && q.Family != "both" {
		return errHandoff
	}
	seen := make(map[netip.Prefix]bool)
	for i, p := range capture {
		if p.String() != q.Capture[i] || p.Bits() < 1 || p.Addr().Is4In6() || p != p.Masked() || seen[p] ||
			p.Bits() >= identity.Subnet.Bits() && identity.Subnet.Contains(p.Addr()) ||
			p.Bits() >= identity.SharedSubnet.Bits() && identity.SharedSubnet.Contains(p.Addr()) {
			return errHandoff
		}
		seen[p] = true
	}
	remote := func(id string) bool {
		_, ok := roster.Find(id)
		return ok && id != self
	}
	selected := q.Peer
	if selected == "auto" {
		selected = fastest
	} else if !remote(selected) {
		return errHandoff
	}
	_, _, err = proxyPolicy(q, selected, func(action string) bool {
		return action == "PROXY" || action == selected || remote(action)
	})
	if err != nil {
		return errHandoff
	}
	return nil
}

// Called only by the local operator under Runtime.change. A manual stop
// supersedes migration even if it occurred before a file was first created.
func (a *Runtime) restoreUpgrade(q Request) error {
	q.Action = "use"
	if a.dir == "" || a.preferenceOverridden || a.engine != nil || a.capture != nil {
		return errHandoffSuperseded
	}
	if _, err := os.Lstat(filepath.Join(a.dir, proxySettingsFile)); !os.IsNotExist(err) {
		return errHandoffSuperseded
	}
	if err := validateHandoff(q, a.r, a.me.ID()); err != nil {
		return err
	}
	saved := proxyPreference{Enabled: true, Mode: q.Mode, Peer: q.Peer, Interface: q.Interface, Family: q.Family,
		Rules: q.Rules, Capture: q.Capture, PauseSystemProxy: q.PauseSystemProxy}
	if err := a.use(q, &saved); err != nil {
		return err
	}
	if err := a.createHandoffPreference(q); err != nil {
		a.preferenceError = err.Error()
		return errors.Join(err, a.stopProxy())
	}
	a.preferenceOverridden = true
	a.preferenceError = ""
	return nil
}

func (a *Runtime) createHandoffPreference(q Request) error {
	// Apply normal validation and durable serialization in a private staging
	// directory. Link publishes the complete file only if still absent.
	tmp, err := os.MkdirTemp(a.dir, ".handoff-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	pending := filepath.Join(tmp, proxySettingsFile)
	defer os.Remove(pending)
	writer := Runtime{dir: tmp, ruleBindings: a.ruleBindings}
	if err := writer.persistPreference(q, true); err != nil {
		return err
	}
	if err := os.Link(pending, filepath.Join(a.dir, proxySettingsFile)); err != nil {
		if os.IsExist(err) {
			return errHandoffSuperseded
		}
		return errors.New("无法安全创建升级后的代理设置")
	}
	return nil
}
