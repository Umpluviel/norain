// Command norain-maintain handles public CSR/certificate files and exact grant
// renewal for an explicitly configured private deployment. It exports no keys.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"norain.local/norain/internal/nrp"
)

func execute(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errors.New("csr | sign | install | renew")
	}
	f := flag.NewFlagSet("maintain", flag.ContinueOnError)
	home := f.String("home", "", "")
	ca := f.String("ca-dir", "", "")
	out := f.String("out", "", "")
	csrPath := f.String("csr", "", "")
	network := f.String("network", "", "")
	device := f.String("device", "", "")
	role := f.String("role", "", "")
	pin := f.String("pin", "", "")
	certPath := f.String("cert", "", "")
	rootPath := f.String("ca", "", "")
	bootstrap := f.Bool("bootstrap", false, "")
	force := f.Bool("force", false, "")
	id := f.String("grant", "", "")
	ttl := f.Int("ttl", 86400, "")
	peer := f.String("peer", "", "")
	iface := f.String("bind-interface", "", "")
	if e := f.Parse(args[1:]); e != nil || f.NArg() != 0 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	switch args[0] {
	case "path":
		n, e := nrp.Load(*home)
		if e != nil {
			return nil, e
		}
		if e = n.BindOutboundInterface(*iface); e != nil {
			return nil, e
		}
		a, e := nrp.ParseAddress(*peer)
		if e != nil {
			return nil, e
		}
		return nrp.Call(n, a, nrp.Object{"action": "observed_address"})
	case "csr":
		b, info, e := nrp.CertificateRequest(*home)
		if e != nil {
			return nil, e
		}
		if *out == "" {
			return nil, errors.New("output path required")
		}
		return info, os.WriteFile(*out, b, 0600)
	case "sign":
		b, e := os.ReadFile(*csrPath)
		if e != nil {
			return nil, e
		}
		leaf, root, e := nrp.SignRefreshRequest(*ca, *network, *device, *role, *pin, b, *force)
		if e != nil {
			return nil, e
		}
		if e = os.WriteFile(*certPath, leaf, 0600); e != nil {
			return nil, e
		}
		if e = os.WriteFile(*rootPath, root, 0600); e != nil {
			return nil, e
		}
		return nrp.Object{"device": *device, "signed": true, "validity_days": 180}, nil
	case "install":
		leaf, e := os.ReadFile(*certPath)
		if e != nil {
			return nil, e
		}
		root, e := os.ReadFile(*rootPath)
		if e != nil {
			return nil, e
		}
		return nrp.InstallRefreshedCertificate(*home, leaf, root, *bootstrap)
	case "renew":
		n, e := nrp.Load(*home)
		if e != nil {
			return nil, e
		}
		a, e := nrp.Local(n)
		if e != nil {
			return nil, e
		}
		return nrp.Call(n, a, nrp.Object{"action": "grant_renew", "id": *id, "ttl_seconds": *ttl})
	}
	return nil, errors.New("INVALID_ARGUMENT")
}
func main() {
	out, e := execute(os.Args[1:])
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}
