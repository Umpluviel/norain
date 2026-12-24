package remote

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"norain.local/norain/internal/control"
)

type Session struct {
	ID        string    `json:"session_id"`
	Actor     string    `json:"actor"`
	Target    string    `json:"target"`
	Mode      string    `json:"mode"` // screen_view, desktop_control, terminal
	TunnelOK  bool      `json:"tunnel_ok"`
	StartedAt time.Time `json:"started_at"`
	Active    bool      `json:"active"`
}

type CheckReport struct {
	Target            string `json:"target"`
	Platform          string `json:"platform"`
	DesktopAvailable  bool   `json:"desktop_available"`
	RDPClient         string `json:"rdp_client,omitempty"`
	SSHClient         string `json:"ssh_client,omitempty"`
	TunnelVerified    bool   `json:"tunnel_verified"`
	PublicFallback    bool   `json:"public_fallback"`
	AutoOpenPorts     bool   `json:"auto_open_ports"`
	DiagnosticNote    string `json:"diagnostic_note"`
}

type Manager struct {
	mu       sync.Mutex
	store    *control.Store
	network  string
	sessions map[string]*Session
}

func NewManager(network string, store *control.Store) *Manager {
	return &Manager{
		store:    store,
		network:  network,
		sessions: map[string]*Session{},
	}
}

// Check inspects local remote capability without modifying ports or falling back to public internet.
func Check(target string, tunnelVerified bool) CheckReport {
	rep := CheckReport{
		Target:         target,
		Platform:       runtime.GOOS,
		TunnelVerified: tunnelVerified,
		PublicFallback: false,
		AutoOpenPorts:  false,
	}
	if p, err := exec.LookPath("ssh"); err == nil {
		rep.SSHClient = p
	}
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("mstsc.exe"); err == nil {
			rep.RDPClient = p
			rep.DesktopAvailable = true
		}
		rep.DiagnosticNote = "Windows desktop client detected; requires active tunnel and target grant"
	} else {
		if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
			rep.DesktopAvailable = true
			if p, err := exec.LookPath("xfreerdp"); err == nil {
				rep.RDPClient = p
			}
			rep.DiagnosticNote = "Linux graphical session detected"
		} else {
			rep.DesktopAvailable = false
			rep.DiagnosticNote = "Headless Linux environment; desktop GUI unavailable (diagnostic only)"
		}
	}
	return rep
}

// StartSession enforces G09:
// - Requires verified tunnel (never falls back to public internet)
// - Requires exact independent target grant (screen_view != desktop_control != terminal)
// - Session is visible to target and can be terminated locally at any time
func (m *Manager) StartSession(actor, target, mode string, tunnelVerified bool) (Session, error) {
	if !tunnelVerified {
		return Session{}, errors.New("TUNNEL_REQUIRED")
	}
	if mode != "screen_view" && mode != "desktop_control" && mode != "terminal" {
		return Session{}, errors.New("INVALID_ARGUMENT")
	}
	if m.store == nil {
		return Session{}, errors.New("GRANT_REQUIRED")
	}
	if _, err := m.store.CheckGrant(m.network, actor, target, mode, time.Now().UTC()); err != nil {
		return Session{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := "rem-" + time.Now().UTC().Format("150405.000000")
	s := &Session{
		ID:        id,
		Actor:     actor,
		Target:    target,
		Mode:      mode,
		TunnelOK:  true,
		StartedAt: time.Now().UTC(),
		Active:    true,
	}
	m.sessions[id] = s
	return *s, nil
}

// Terminate lets the target immediately stop an active remote session.
func (m *Manager) Terminate(sessionID, requester string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok {
		return errors.New("TARGET_UNAVAILABLE")
	}
	if requester != s.Target && requester != s.Actor {
		return errors.New("POLICY_DENIED")
	}
	s.Active = false
	return nil
}

func (m *Manager) ActiveSessions(target string) []Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Session
	for _, s := range m.sessions {
		if s.Active && (target == "" || s.Target == target) {
			out = append(out, *s)
		}
	}
	return out
}
