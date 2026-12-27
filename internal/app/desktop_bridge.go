package app

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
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
	if opts["--profile"] != "" && hasExitOptions(opts) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if opts["--profile"] != "" {
		return planDesktopProfile(opts)
	}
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
	if opts["--allow"] == "public" {
		text = fmt.Sprintf("%s → %s   ·   公网目标，仍受授权及分流规则限制", p.options.Listen, p.options.RemoteEndpoint)
	}
	if p.options.PolicyForClient != nil {
		text += "   ·   按已核验进程分流，未登记进程拒绝"
	}
	if p.outboundInterface != "" {
		text += "   ·   NRP TCP 出站网卡 " + p.outboundInterface
	}
	p.primaryFingerprint = n.Fingerprint
	if pair := p.pair.snapshot(); pair != nil {
		second := n
		if p.pair.home != "" {
			second, err = DesktopClient(p.pair.home, "proxy")
			if err != nil {
				return nil, err
			}
		}
		if pair.Backup == second.Device {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		p.backupFingerprint = second.Fingerprint
		scope := fmt.Sprintf("%d 个目标", len(p.options.Allow))
		if opts["--allow"] == "public" {
			scope = "公网目标"
		}
		text = fmt.Sprintf("%s → %s  ·  离线 %d 秒后使用 %s，恢复 %d 秒后回切  ·  %s", p.options.Listen, pair.Primary, pair.FailAfter, pair.Backup, pair.RecoverAfter, scope)
	}
	return &DesktopForwardPlan{opts: maps.Clone(opts), digest: d, identity: n.Fingerprint, p: p, Preview: text}, nil
}

func planDesktopProfile(opts map[string]string) (*DesktopForwardPlan, error) {
	if err := checkModuleEnabled("C1", "gui", opts); err != nil {
		return nil, err
	}
	profile := opts["--profile"]
	before, err := desktopDigest(profile)
	if err != nil {
		return nil, errors.New("INVALID_PROXY_PROFILE")
	}
	plan, err := planForward("C1", opts)
	if err != nil {
		return nil, err
	}
	after, err := desktopDigest(profile)
	if err != nil || before != after {
		return nil, errors.New("PREVIEW_CHANGED")
	}
	if plan.requireCA && opts["--ca"] == "" {
		return nil, errors.New("CA_REQUIRED")
	}
	var ca [32]byte
	if path := opts["--ca"]; path != "" {
		data, _, err := statefile.ReadSnapshot(path, 65536)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("INVALID_CA")
		}
		ca = sha256.Sum256(data)
		plan.options.ProfileRoots = roots
		plan.options.CAFile = ""
	}
	plan.home = "" // A standalone profile must never create an unissued NRP home.
	o := plan.options
	text := fmt.Sprintf("%s → %s   ·   %s   ·   TLS 名称 %s", o.Listen, o.RemoteEndpoint, o.RemoteProtocol, o.ServerName)
	if o.FallbackEndpoint != "" {
		text += "   ·   备用 " + o.FallbackEndpoint
	}
	return &DesktopForwardPlan{opts: maps.Clone(opts), digest: after, identity: fmt.Sprintf("%x", ca), p: plan, Preview: text}, nil
}

// The launch password is never part of the retained preview or its options.
func (p *DesktopForwardPlan) ServeProfile(ctx context.Context, password string, ready func(string)) error {
	if p.p.options.NativeRules == nil || password == "" {
		return errors.New("CREDENTIAL_REQUIRED")
	}
	plan := p.p
	plan.options.Password = password
	_, err := plan.serve(ctx, ready)
	return err
}

func (p *DesktopForwardPlan) ProfileStats() (string, uint64, uint64, int64, string) {
	st := p.p.options.Stats.Snapshot()
	carrier := st.Paths["upstream"].Transport
	if carrier == "" {
		carrier = p.p.options.RemoteProtocol
	}
	if st.Paths["direct"].Active > 0 {
		if st.Paths["upstream"].Active == 0 {
			carrier = "direct"
		} else {
			carrier += " + direct"
		}
	}
	return carrier, st.BytesSent, st.BytesReceived, st.Active, st.LastError
}

func (p *DesktopForwardPlan) ExitSelection() *ExitSelection {
	if p == nil {
		return nil
	}
	return p.p.pair.snapshot()
}

func (p *DesktopForwardPlan) RoutingSnapshot() *proto.ForwardRouteSnapshot {
	if p == nil {
		return nil
	}
	return p.p.options.Stats.Snapshot().Routing
}

func (p *DesktopForwardPlan) Matches(next *DesktopForwardPlan) bool {
	return p != nil && next != nil && maps.Equal(p.opts, next.opts) && p.digest == next.digest && p.identity == next.identity && p.p.backupFingerprint == next.p.backupFingerprint && p.Preview == next.Preview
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
