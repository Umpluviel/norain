package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/dnsroute"
	"norain.local/norain/internal/routing"
)

func loadDNSRouting(v config.Values) (*routing.Policy, routing.Lookup, error) {
	p, err := v.RoutePolicy(v["policy.application"].(string))
	if err != nil {
		return nil, nil, err
	}
	lookup, err := loadRoutingLookup(v)
	return &p, lookup, err
}

func loadRoutingLookup(v config.Values) (routing.Lookup, error) {
	lines := v["policy.dns"].([]string)
	if len(lines) == 0 {
		return net.DefaultResolver.LookupNetIP, nil
	}
	r, err := dnsroute.Parse(lines)
	if err != nil {
		return nil, err
	}
	return r.LookupNetIP, nil
}

func dnsCommand(ctx context.Context, args []string) (Result, error) {
	invalid := errors.New("INVALID_ARGUMENT")
	if len(args) < 3 || len(args)%2 != 1 {
		return nil, invalid
	}
	keys := map[string]string{}
	for i := 1; i < len(args); i += 2 {
		if keys[args[i]] != "" || args[i+1] == "" {
			return nil, invalid
		}
		keys[args[i]] = args[i+1]
	}
	path := keys["--config"]
	if path == "" {
		return nil, invalid
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("INVALID_SETTINGS")
	}
	v, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	switch args[0] {
	case "decide":
		if len(keys) != 2 && !(len(keys) == 3 && keys["--application"] != "") || keys["--target"] == "" {
			return nil, invalid
		}
		return ExplainRouting(v, keys["--target"], keys["--application"])
	case "lookup":
		network := keys["--network"]
		if network == "" {
			network = "ip"
			keys["--network"] = network
		}
		if len(keys) != 3 || keys["--name"] == "" {
			return nil, invalid
		}
		// Diagnostics require an explicit upstream and never fall back to host DNS.
		if len(v["policy.dns"].([]string)) == 0 {
			return nil, errors.New("DNS_NO_MATCH")
		}
		lookup, err := loadRoutingLookup(v)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		ips, err := lookup(ctx, network, keys["--name"])
		if err != nil {
			return nil, err
		}
		return Result{"addresses": ips}, nil
	case "update", "rollback", "import":
		backup := path + ".dns-previous"
		source := backup
		if args[0] == "import" {
			source = keys["--source"]
			if len(keys) != 4 || source == "" || keys["--dataset"] == "" || len(keys["--sha256"]) != 64 {
				return nil, invalid
			}
		} else if args[0] == "update" {
			source = keys["--candidate"]
			if len(keys) != 2 || source == "" {
				return nil, invalid
			}
		} else if len(keys) != 1 {
			return nil, invalid
		}
		lock, err := os.OpenFile(path+".dns-lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		defer os.Remove(lock.Name())
		defer lock.Close()
		v, err = config.Load(path)
		if err != nil {
			return nil, err
		}
		info, err := os.Lstat(source)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("INVALID_SETTINGS")
		}
		var candidate config.Values
		if args[0] == "import" {
			file, err := os.Open(source)
			if err != nil {
				return nil, err
			}
			defer file.Close()
			data, err := io.ReadAll(io.LimitReader(file, 65537))
			if err != nil {
				return nil, err
			}
			if !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(data)), keys["--sha256"]) {
				return nil, errors.New("DATASET_DIGEST_MISMATCH")
			}
			label := keys["--dataset"]
			rows, err := routing.ImportDataset(label, data)
			if err != nil {
				return nil, err
			}
			candidate = maps.Clone(v)
			for _, old := range v["policy.datasets"].([]string) {
				if strings.Fields(old)[0] != label {
					rows = append(rows, old)
				}
			}
			candidate["policy.datasets"] = rows
		} else {
			candidate, err = config.Load(source)
			if err != nil {
				return nil, err
			}
			if v["policy.application_pid"] != int64(0) && candidate["policy.application"] != v["policy.application"] {
				return nil, invalid
			}
		}
		fields := []string{"policy.routes", "policy.application", "policy.datasets", "policy.dns", "policy.preset", "policy.exit"}
		prior := config.Defaults()
		// These fields validate app-specific backup rules but are never imported
		// from a candidate or rolled back onto a new process identity.
		prior["policy.application_pid"] = v["policy.application_pid"]
		prior["policy.processes"] = v["policy.processes"]
		for _, key := range fields {
			prior[key] = v[key]
			v[key] = candidate[key]
		}
		data, err := config.MarshalTOML(v)
		if err != nil {
			return nil, err
		}
		if _, err = config.Parse(data); err != nil {
			return nil, err
		}
		if args[0] != "rollback" {
			if err = config.SaveTOML(backup, prior); err != nil {
				return nil, err
			}
		}
		if err = config.SaveTOML(path, v); err != nil {
			return nil, err
		}
		return Result{"applied": args[0], "reload": "next invocation"}, nil
	}
	return nil, invalid
}

// ExplainRouting reports the configured decision without querying DNS or
// claiming that an exit has been reached. App is a diagnostic selector only.
func ExplainRouting(v config.Values, target, app string) (Result, error) {
	processes, err := v.Processes()
	if err != nil {
		return nil, err
	}
	if len(processes) > 0 {
		found := false
		for _, p := range processes {
			if p.Label == app {
				found = true
			}
		}
		if !found {
			return nil, errors.New("APPLICATION_REQUIRED")
		}
	} else {
		configured := v["policy.application"].(string)
		if app != "" && app != configured {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		app = configured
	}
	p, err := v.RoutePolicy(app)
	if err != nil {
		return nil, err
	}
	d, m, err := p.Explain(target)
	dns := "none"
	if err == nil {
		if _, e := netip.ParseAddrPort(d.Target); e != nil {
			dns = "exit"
			if d.Action == "direct" {
				dns = "client-system"
				if len(v["policy.dns"].([]string)) > 0 {
					dns = "client-configured"
				}
			}
		}
	}
	return Result{"decision": d, "match": m, "action": d.Action, "exit": d.Exit, "dns_source": dns, "actual_exit": "unknown", "network_io": false, "applied": false}, err
}
