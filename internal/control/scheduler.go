package control

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

type ServerEntry struct {
	Device        string    `json:"device"`
	Address       string    `json:"address"`
	Priority      int       `json:"priority"`
	LatencyMS     float64   `json:"latency_ms"`
	Load          float64   `json:"load"`
	Healthy       bool      `json:"healthy"`
	RelayAllowed  bool      `json:"relay_allowed"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type PathSelection struct {
	Target      string   `json:"target"`
	Path        string   `json:"path"` // direct, relay
	Coordinator string   `json:"coordinator,omitempty"`
	Relay       string   `json:"relay,omitempty"`
	Candidates  []string `json:"candidates"`
	Reason      string   `json:"reason"`
}

type Scheduler struct {
	mu           sync.Mutex
	servers      map[string]ServerEntry
	directStreak map[string]int
	activePath   map[string]string
	stableWindow int
}

func NewScheduler(stableWindow int) *Scheduler {
	if stableWindow <= 0 {
		stableWindow = 2
	}
	return &Scheduler{
		servers:      map[string]ServerEntry{},
		directStreak: map[string]int{},
		activePath:   map[string]string{},
		stableWindow: stableWindow,
	}
}

func (s *Scheduler) UpsertServer(e ServerEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servers[e.Device] = e
}

func (s *Scheduler) MarkOffline(device string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.servers[device]; ok {
		e.Healthy = false
		s.servers[device] = e
	}
}

// SelectCoordinator picks the best healthy, non-expired server deterministically:
// Priority (asc) -> LatencyMS (asc) -> Load (asc) -> Device ID (asc).
func (s *Scheduler) SelectCoordinator(now time.Time) (ServerEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []ServerEntry
	for _, e := range s.servers {
		if e.Healthy && (e.ExpiresAt.IsZero() || now.Before(e.ExpiresAt)) {
			list = append(list, e)
		}
	}
	if len(list) == 0 {
		return ServerEntry{}, errors.New("LOCATOR_UNAVAILABLE")
	}
	slices.SortFunc(list, func(a, b ServerEntry) int {
		if a.Priority != b.Priority {
			if a.Priority < b.Priority {
				return -1
			}
			return 1
		}
		if a.LatencyMS != b.LatencyMS {
			if a.LatencyMS < b.LatencyMS {
				return -1
			}
			return 1
		}
		if a.Load != b.Load {
			if a.Load < b.Load {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Device, b.Device)
	})
	return list[0], nil
}

// SelectPath implements direct-first, relay-on-failure, forbid-relay-when-never,
// and stability-window switchback to direct.
// Hard policy constraints (always/force, never) are evaluated before candidate
// reachability and stable-window holdback.
func (s *Scheduler) SelectPath(target string, directReachable bool, relayPolicy string, now time.Time) (PathSelection, error) {
	coord, coordErr := s.SelectCoordinator(now)
	s.mu.Lock()
	defer s.mu.Unlock()

	policy := strings.ToLower(strings.TrimSpace(relayPolicy))
	if policy == "always" || policy == "force" {
		if coordErr != nil || !coord.RelayAllowed {
			return PathSelection{}, errors.New("RELAY_UNAVAILABLE")
		}
		s.directStreak[target] = 0
		s.activePath[target] = "relay"
		return PathSelection{
			Target:      target,
			Path:        "relay",
			Coordinator: coord.Device,
			Relay:       coord.Device,
			Candidates:  []string{"relay:" + coord.Device},
			Reason:      "POLICY_ALWAYS_RELAY",
		}, nil
	}

	if policy == "never" {
		if !directReachable {
			s.directStreak[target] = 0
			delete(s.activePath, target)
			return PathSelection{}, errors.New("POLICY_DENIED")
		}
		s.directStreak[target] = s.stableWindow
		s.activePath[target] = "direct"
		coordName := ""
		if coordErr == nil {
			coordName = coord.Device
		}
		return PathSelection{
			Target:      target,
			Path:        "direct",
			Coordinator: coordName,
			Candidates:  []string{"direct"},
			Reason:      "DIRECT_PREFERRED",
		}, nil
	}

	cur := s.activePath[target]
	if directReachable {
		if cur == "relay" {
			s.directStreak[target]++
			if s.directStreak[target] < s.stableWindow && coordErr == nil && coord.RelayAllowed {
				return PathSelection{
					Target:      target,
					Path:        "relay",
					Coordinator: coord.Device,
					Relay:       coord.Device,
					Candidates:  []string{"direct", "relay:" + coord.Device},
					Reason:      "WAITING_STABLE_WINDOW",
				}, nil
			}
		}
		s.directStreak[target] = s.stableWindow
		s.activePath[target] = "direct"
		coordName := ""
		if coordErr == nil {
			coordName = coord.Device
		}
		return PathSelection{
			Target:      target,
			Path:        "direct",
			Coordinator: coordName,
			Candidates:  []string{"direct"},
			Reason:      "DIRECT_PREFERRED",
		}, nil
	}

	// Direct failed
	s.directStreak[target] = 0
	if coordErr != nil || !coord.RelayAllowed {
		return PathSelection{}, errors.New("TARGET_UNAVAILABLE")
	}
	s.activePath[target] = "relay"
	return PathSelection{
		Target:      target,
		Path:        "relay",
		Coordinator: coord.Device,
		Relay:       coord.Device,
		Candidates:  []string{"relay:" + coord.Device},
		Reason:      "DIRECT_FAILED_RELAY_FALLBACK",
	}, nil
}
