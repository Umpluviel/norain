package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"time"

	"norain.local/norain/internal/nrp"
)

func runEnrollment(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	invalid := errors.New("INVALID_ARGUMENT")
	home, op := opts["--home"], words[1]
	server := nrp.InferDeviceRole(role) == "server"
	if home == "" || server == (op == "join") || flags["--yes"] && flags["--dry-run"] {
		return nil, invalid
	}
	for k := range flags {
		if k != "--dry-run" && k != "--yes" && k != "--json" {
			return nil, invalid
		}
	}
	for k := range opts {
		if k != "--home" && !(op == "join" && k == "--input") && !((op == "invite" || op == "reinvite") && slices.Contains([]string{"--listen", "--endpoint", "--out", "--ttl"}, k)) {
			return nil, invalid
		}
	}
	if !flags["--yes"] && !flags["--dry-run"] {
		return nil, errors.New("CONFIRM_REQUIRED")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if op == "join" {
		if len(words) != 2 || opts["--input"] == "" {
			return nil, invalid
		}
		return nrp.JoinNetwork(ctx, home, opts["--input"], flags["--dry-run"])
	}
	if len(words) != 3 || !nrp.ValidDeviceID(words[2]) {
		return nil, invalid
	}
	preview := Result{"action": "network_" + op, "device": words[2], "network_io": false, "applied": false}
	if op == "create" {
		if flags["--dry-run"] {
			return preview, nil
		}
		return nrp.CreateNetwork(home, words[2])
	}
	listen, locator, out := opts["--listen"], opts["--endpoint"], opts["--out"]
	host, p, e := net.SplitHostPort(listen)
	port, pe := strconv.ParseUint(p, 10, 16)
	if e != nil || pe != nil || port == 0 || net.ParseIP(host) == nil || out == "" {
		return nil, invalid
	}
	ttl := 600
	if opts["--ttl"] != "" {
		ttl, e = strconv.Atoi(opts["--ttl"])
		if e != nil || ttl < 1 || ttl > 3600 {
			return nil, invalid
		}
	}
	n, e := nrp.Load(home)
	if e != nil {
		return nil, e
	}
	a, e := nrp.ParseAddress(locator)
	if e != nil || !n.IsServer() || a.Device != n.Device || n.Device == words[2] {
		return nil, invalid
	}
	invite := nrp.Invite
	if op == "reinvite" {
		next, e := n.NextMemberID(words[2])
		if e != nil {
			return nil, e
		}
		preview["replaces"], preview["device"] = words[2], next
		invite = nrp.Reinvite
	}
	if flags["--dry-run"] {
		preview["listen"], preview["server"], preview["ttl_seconds"] = listen, locator, ttl
		return preview, nil
	}
	return invite(ctx, n, words[2], listen, locator, time.Duration(ttl)*time.Second, func(data []byte) error {
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if os.IsExist(err) {
			return errors.New("ALREADY_EXISTS")
		}
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		if closeErr := f.Close(); err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		fmt.Fprintf(os.Stderr, "已生成一次性邀请，等待 %s 加入，有效期 %d 秒。仅通过可信渠道传递文件。\n", preview["device"], ttl)
		return nil
	})
}

func runNetworkMembers(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	invalid := errors.New("INVALID_ARGUMENT")
	home, op := opts["--home"], words[1]
	if nrp.InferDeviceRole(role) != "server" || home == "" {
		return nil, invalid
	}
	for k := range opts {
		if k != "--home" && !(op != "members" && k == "--fingerprint") && !(op == "annotate" && (k == "--name" || k == "--note")) {
			return nil, invalid
		}
	}
	for k := range flags {
		if k != "--json" && !(op == "members" && k == "--live") && !(op != "members" && (k == "--yes" || k == "--dry-run")) && !(op == "annotate" && k == "--clear-note") {
			return nil, invalid
		}
	}
	if op == "members" && len(words) != 2 || op != "members" && len(words) != 3 || flags["--yes"] && flags["--dry-run"] || flags["--clear-note"] && opts["--note"] != "" {
		return nil, invalid
	}
	if op != "members" && !flags["--yes"] && !flags["--dry-run"] {
		return nil, errors.New("CONFIRM_REQUIRED")
	}
	if op != "members" && flags["--yes"] && len(opts["--fingerprint"]) != 64 {
		return nil, invalid
	}
	n, e := nrp.Load(home)
	if e != nil {
		return nil, e
	}
	if op == "members" {
		list, e := n.Members()
		if e != nil {
			return nil, e
		}
		out := Result{"action": "network_members", "network": n.Network, "owner": n.Device, "members": list, "applied": false, "network_io": flags["--live"]}
		if flags["--live"] {
			a, err := nrp.Local(n)
			if err != nil {
				return nil, err
			}
			peers, err := nrp.Call(n, a, nrp.Object{"action": "peers"})
			if err != nil {
				return nil, err
			}
			out["registered"] = peers["clients"]
		}
		return out, nil
	}
	var name, note *string
	if v := opts["--name"]; v != "" {
		name = &v
	}
	if v := opts["--note"]; v != "" || flags["--clear-note"] {
		note = &v
	}
	d, e := n.ChangeMember(words[2], opts["--fingerprint"], name, note, op == "remove", flags["--dry-run"])
	if e != nil {
		return nil, e
	}
	return Result{"action": "network_" + op, "device": d.Device, "network": n.Network, "fingerprint": d.Fingerprint, "member": d, "applied": flags["--yes"], "network_io": false}, nil
}
