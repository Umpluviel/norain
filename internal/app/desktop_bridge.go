package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/statefile"
)

// DesktopClient loads the same identity and module gates as the C1 CLI.
func DesktopClient(home string, module string) (*nrp.Node, error) {
	opts := map[string]string{"--home": home}
	for _, name := range []string{"gui", module} {
		if err := checkModuleEnabled("C1", name, opts); err != nil {
			return nil, err
		}
	}
	n, err := nrp.Load(home)
	if err != nil {
		return nil, err
	}
	if !nodeMatchesRole(n, "C1") {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	return n, nil
}

// DesktopForwardPlan keeps the exact parsed policy behind the preview.
type DesktopForwardPlan struct {
	opts     map[string]string
	digest   [32]byte
	identity string
	p        forwardPlan
	Preview  string
}

func desktopDigest(path string) ([32]byte, error) {
	if path == "" {
		return [32]byte{}, nil
	}
	b, _, err := statefile.ReadSnapshot(path, 65536)
	return sha256.Sum256(b), err
}

func PlanDesktopForward(opts map[string]string) (*DesktopForwardPlan, error) {
	n, err := DesktopClient(opts["--home"], "proxy")
	if err != nil {
		return nil, err
	}
	d, err := desktopDigest(opts["--config"])
	if err != nil {
		return nil, err
	}
	p, err := planForward("C1", opts)
	if err != nil {
		return nil, err
	}
	after, err := desktopDigest(opts["--config"])
	if err != nil || after != d {
		return nil, errors.New("PREVIEW_CHANGED")
	}
	exits := strings.Split(p.options.RemoteEndpoint, ",")
	if p.options.RemoteProtocol == "nrp" && slices.Contains(exits, n.Device) {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	var direct, blocked int
	if p.options.Routes != nil {
		for _, target := range p.options.Allow {
			decision, e := p.options.Routes.Decide(target)
			switch {
			case e != nil || decision.Action == "block" || decision.Action == "proxy" && !slices.Contains(exits, decision.Exit):
				blocked++
			case decision.Action == "direct":
				direct++
			}
		}
	}
	text := fmt.Sprintf("%s → %s   ·   TCP 代理 %d  直连 %d  拒绝 %d", p.options.Listen, p.options.RemoteEndpoint, len(p.options.Allow)-direct-blocked, direct, blocked)
	return &DesktopForwardPlan{opts: maps.Clone(opts), digest: d, identity: n.Fingerprint, p: p, Preview: text}, nil
}

func (p *DesktopForwardPlan) Matches(next *DesktopForwardPlan) bool {
	return p != nil && next != nil && maps.Equal(p.opts, next.opts) && p.digest == next.digest && p.identity == next.identity && p.Preview == next.Preview
}

func (p *DesktopForwardPlan) Serve(ctx context.Context, ready func(string)) error {
	_, err := servePlannedForward(ctx, "C1", p.opts, p.p, ready)
	return err
}

// DesktopRPC only calls a verified local client, never a remote runtime address.
func DesktopRPC(home, action, arg string) (Result, error) {
	if _, err := DesktopClient(home, "mesh"); err != nil {
		return nil, err
	}
	n, addr, err := loopbackStatusNode("C1", home)
	if err != nil {
		return nil, err
	}
	req := nrp.Object{"action": action}
	switch action {
	case "peers":
	case "connect":
		req["locator"] = arg
	case "probe":
		req["target"] = arg
	default:
		return nil, errors.New("INVALID_ARGUMENT")
	}
	return nrp.Call(n, addr, req)
}
