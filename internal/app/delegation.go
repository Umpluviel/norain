package app

import (
	"errors"
	"slices"
	"strings"

	"norain.local/norain/internal/control"
	"norain.local/norain/internal/nrp"
)

// Cursor pages avoid overflowing MaxControl as the local history grows.
func managementPages(role string, opts map[string]string, req nrp.Object, key string) (Result, error) {
	var rows []any
	cursor := ""
	for {
		req["after"] = cursor
		page, e := callLocalNode(role, opts, req)
		if e != nil {
			return nil, e
		}
		batch, ok := page[key].([]any)
		if !ok && page[key] != nil {
			return nil, errors.New("INCOMPATIBLE")
		}
		rows = append(rows, batch...)
		next, _ := page["next_after"].(string)
		if next == "" {
			delete(page, "next_after")
			page[key] = rows
			return page, nil
		}
		if next <= cursor || len(batch) == 0 || len(rows) > 65536 {
			return nil, errors.New("INCOMPATIBLE")
		}
		cursor = next
	}
}

func runManagement(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	invalid := errors.New("INVALID_ARGUMENT")
	if len(words) < 3 || !nrp.ValidDeviceID(words[2]) || opts["--home"] == "" || flags["--dry-run"] && flags["--yes"] {
		return nil, invalid
	}
	for k := range flags {
		if k != "--json" && k != "--yes" && k != "--dry-run" {
			return nil, invalid
		}
	}
	for k := range opts {
		if k != "--home" && k != "--fingerprint" && k != "--name" {
			return nil, invalid
		}
	}
	if e := checkModuleEnabled(role, "mesh", opts); e != nil {
		return nil, e
	}
	if words[1] == "permissions" {
		if len(words) != 3 || len(opts) != 1 || flags["--yes"] || flags["--dry-run"] {
			return nil, invalid
		}
		return managementPages(role, opts, nrp.Object{"action": "permission_status_send", "target": words[2]}, "grants")
	}
	if len(words) != 4 && len(words) != 6 {
		return nil, invalid
	}
	scope := "manage_" + words[3]
	if !control.IsManagement(scope) {
		return nil, invalid
	}
	req := nrp.Object{"action": "manage_send", "target": words[2], "scope": scope, "operation": "list"}
	if len(words) == 4 {
		if len(opts) != 1 || flags["--yes"] || flags["--dry-run"] {
			return nil, invalid
		}
		key := "grants"
		if scope == "manage_members" {
			key = "members"
		}
		return managementPages(role, opts, req, key)
	}
	op, id := words[4], words[5]
	if !flags["--yes"] && !flags["--dry-run"] {
		return nil, errors.New("CONFIRM_REQUIRED")
	}
	req["preview"], req["operation"] = flags["--dry-run"], op
	if scope == "manage_members" {
		name, fp := opts["--name"], opts["--fingerprint"]
		if !nrp.ValidDeviceID(id) || len(fp) != 64 || (op != "rename" && op != "remove") || (op == "rename") != (name != "") {
			return nil, invalid
		}
		req["subject"], req["fingerprint"], req["name"] = id, fp, name
	} else {
		if len(opts) != 1 || !slices.Contains([]string{"approve", "deny", "revoke"}, op) || !strings.HasPrefix(id, "gr-") || len(id) != 35 {
			return nil, invalid
		}
		req["id"] = id
	}
	out, err := callLocalNode(role, opts, req)
	if err != nil {
		return nil, err
	}
	out["network_io"] = true
	return out, nil
}
