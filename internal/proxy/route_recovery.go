package proxy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"norain.local/norain/internal/identity"
)

// TUN addresses and routes disappear with the ephemeral interface. Linux
// policy rules and Windows routes on the physical adapter can outlive it.
// Never replay command text from an on-disk profile. Record only typed keys.
const routeFile = "routes-recovery.json"

type routeClaim struct {
	Family int
	// Linux selectors and protocol tag.
	Pref     int    `json:",omitempty"`
	Selector string `json:",omitempty"`
	OIF      string `json:",omitempty"`
	Protocol int    `json:",omitempty"`
	// Windows next hop, interface index and per-route metric.
	Index   int        `json:",omitempty"`
	Gateway netip.Addr `json:",omitzero"`
	Metric  int        `json:",omitempty"`
	// A Linux source/target exception or a Windows physical host route.
	Host netip.Addr `json:",omitzero"`
	// A TUN capture prefix is transient and can never be read from disk.
	capture netip.Prefix
}

func (c routeClaim) hostValid() bool {
	return c.Host.IsGlobalUnicast() && !c.Host.Is4In6() && !identity.Subnet.Contains(c.Host) &&
		c.Host.Zone() == "" && c.Host.Is4() == (c.Family == 4)
}

type routeJournal struct {
	Version int
	OS      string
	Tunnel  string
	Entries []routeClaim
	path    string
	probe   func(routeClaim) (bool, error)
	run     func(...string) (string, error)
}

var errRouteOwnership = errors.New("代理路由已变化或归属无法确认，保留现有条目，请先核对系统路由")

func newRouteJournal(dir, tun string) *routeJournal {
	return &routeJournal{Version: 1, OS: runtime.GOOS, Tunnel: tun, path: filepath.Join(dir, routeFile), probe: probeRoute, run: command}
}

func (j *routeJournal) save(next []routeClaim) error {
	if len(next) == 0 {
		if err := os.Remove(j.path); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		snapshot := *j
		snapshot.Entries = next
		if err := identity.Write(j.path, snapshot); err != nil {
			return err
		}
	}
	j.Entries = next
	return nil
}

func (j *routeJournal) install(c routeClaim) (func() error, error) {
	if !c.valid() || slices.Contains(j.Entries, c) {
		return nil, errRouteOwnership
	}
	if present, err := j.probe(c); err != nil {
		return nil, err
	} else if present {
		return nil, errRouteOwnership
	}
	// A failed checkpoint must leave the system untouched. After the checkpoint
	// a crash before or after the add can be reconciled by querying the OS.
	if err := j.save(append(slices.Clone(j.Entries), c)); err != nil {
		return nil, err
	}
	undo := func() error { return j.remove(c) }
	if _, err := j.run(c.args(true)...); err != nil {
		return undo, err
	}
	if present, err := j.probe(c); err != nil {
		return undo, err
	} else if !present {
		return undo, errRouteOwnership
	}
	return undo, nil
}

func (j *routeJournal) remove(c routeClaim) error {
	i := slices.Index(j.Entries, c)
	if i < 0 {
		return nil
	}
	present, err := j.probe(c)
	if err != nil {
		return err
	}
	if present {
		if _, err := j.run(c.args(false)...); err != nil {
			return err
		}
	}
	// Keep the record on either a failed delete or a failed journal update.
	// A later retry also copes with the OS having removed the route itself.
	return j.save(slices.Delete(slices.Clone(j.Entries), i, i+1))
}

// RecoverRoutes only runs under the exclusive system tunnel lease.
func RecoverRoutes(dir, iface string) error {
	return newRouteJournal(dir, iface).recover()
}

func (j *routeJournal) recover() error {
	info, err := os.Lstat(j.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return errRouteOwnership
	}
	raw, err := os.ReadFile(j.path)
	if err != nil {
		return err
	}
	var prior routeJournal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !jsontext.Value(raw).IsValid() || dec.Decode(&prior) != nil || prior.Version != 1 || prior.OS != j.OS || prior.Tunnel != j.Tunnel || len(prior.Entries) == 0 {
		return fmt.Errorf("%s 无法校验，请核对原配置及网卡名称", routeFile)
	}
	seen := map[routeClaim]bool{}
	for _, c := range prior.Entries {
		if !c.valid() || seen[c] {
			return errRouteOwnership
		}
		seen[c] = true
	}
	j.Entries = slices.Clone(prior.Entries)
	var errs []error
	for i := len(prior.Entries) - 1; i >= 0; i-- {
		if err := j.remove(prior.Entries[i]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (r *RouteSet) persistRoute(c routeClaim) error {
	undo, err := r.journal.install(c)
	if undo != nil {
		r.undo = append(r.undo, undo)
	}
	return err
}
