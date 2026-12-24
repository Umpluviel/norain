package control

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
)

type Rule struct {
	ID       string `json:"id"`
	Priority int    `json:"priority"`
	Device   string `json:"device,omitempty"`
	Process  string `json:"process,omitempty"`
	Domain   string `json:"domain,omitempty"`
	CIDR     string `json:"cidr,omitempty"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Action   string `json:"action"` // block, deny, direct, proxy
}

type Flow struct {
	Device   string `json:"device,omitempty"`
	Process  string `json:"process,omitempty"`
	Domain   string `json:"domain,omitempty"`
	IP       string `json:"ip,omitempty"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

type RouteDecision struct {
	Action      string   `json:"action"`
	Exit        string   `json:"exit"`
	MatchedRule string   `json:"matched_rule,omitempty"`
	Reason      string   `json:"reason"`
	Isolated    bool     `json:"isolated"`
	Candidates  []string `json:"candidates"`
}

type PolicyEngine struct {
	mu            sync.RWMutex
	defaultAction string
	rules         []Rule
	isolated      bool
}

func NewPolicyEngine(defaultAction string, rules []Rule) *PolicyEngine {
	if defaultAction == "" {
		defaultAction = "unset"
	}
	return &PolicyEngine{
		defaultAction: defaultAction,
		rules:         slices.Clone(rules),
	}
}

func (e *PolicyEngine) SetIsolation(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.isolated = on
}

func (e *PolicyEngine) Isolated() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.isolated
}

func (e *PolicyEngine) Rules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return slices.Clone(e.rules)
}

func (r Rule) matches(f Flow) bool {
	if r.Device != "" && !strings.EqualFold(r.Device, f.Device) {
		return false
	}
	if r.Process != "" && !strings.EqualFold(r.Process, f.Process) {
		return false
	}
	if r.Protocol != "" && !strings.EqualFold(r.Protocol, f.Protocol) {
		return false
	}
	if r.Port != 0 && r.Port != f.Port {
		return false
	}
	if r.Domain != "" {
		d := strings.ToLower(strings.TrimSuffix(f.Domain, "."))
		rd := strings.ToLower(strings.TrimSuffix(r.Domain, "."))
		if d == "" || (d != rd && !strings.HasSuffix(d, "."+rd)) {
			return false
		}
	}
	if r.CIDR != "" {
		ip, err := netip.ParseAddr(f.IP)
		if err != nil {
			return false
		}
		if strings.Contains(r.CIDR, "/") {
			pfx, err := netip.ParsePrefix(r.CIDR)
			if err != nil || !pfx.Contains(ip) {
				return false
			}
		} else {
			rip, err := netip.ParseAddr(r.CIDR)
			if err != nil || rip != ip {
				return false
			}
		}
	}
	return true
}

// Explain evaluates a flow with strict precedence:
// 1. Isolation mode blocks all non-control data flows.
// 2. Explicit block/deny rules ALWAYS override direct/proxy rules.
// 3. Lowest Priority (then lexical ID) wins within the same tier.
// 4. DefaultAction applies if no rule matches.
func (e *PolicyEngine) Explain(f Flow) RouteDecision {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.isolated {
		return RouteDecision{
			Action:     "block",
			Exit:       "none",
			Reason:     "ISOLATION_ACTIVE",
			Isolated:   true,
			Candidates: []string{"block"},
		}
	}

	var denies []Rule
	var allows []Rule
	for _, r := range e.rules {
		if !r.matches(f) {
			continue
		}
		switch strings.ToLower(r.Action) {
		case "block", "deny":
			denies = append(denies, r)
		case "direct", "proxy":
			allows = append(allows, r)
		}
	}
	sortRules := func(list []Rule) {
		slices.SortFunc(list, func(a, b Rule) int {
			if a.Priority != b.Priority {
				if a.Priority < b.Priority {
					return -1
				}
				return 1
			}
			return strings.Compare(a.ID, b.ID)
		})
	}
	sortRules(denies)
	sortRules(allows)

	if len(denies) > 0 {
		win := denies[0]
		return RouteDecision{
			Action:      win.Action,
			Exit:        "none",
			MatchedRule: win.ID,
			Reason:      "EXPLICIT_DENY_PRECEDENCE",
			Isolated:    false,
			Candidates:  []string{win.Action},
		}
	}
	if len(allows) > 0 {
		win := allows[0]
		cands := []string{win.Action}
		return RouteDecision{
			Action:      win.Action,
			Exit:        win.Action,
			MatchedRule: win.ID,
			Reason:      "RULE_MATCH",
			Isolated:    false,
			Candidates:  cands,
		}
	}
	if e.defaultAction == "direct" || e.defaultAction == "proxy" {
		return RouteDecision{
			Action:     e.defaultAction,
			Exit:       e.defaultAction,
			Reason:     "DEFAULT_POLICY",
			Isolated:   false,
			Candidates: []string{e.defaultAction},
		}
	}
	return RouteDecision{
		Action:     "deny",
		Exit:       "none",
		Reason:     "DEFAULT_DENY_OR_UNSET",
		Isolated:   false,
		Candidates: []string{"deny"},
	}
}
