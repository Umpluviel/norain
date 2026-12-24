package watchdog

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"sync"
	"time"
)

type DeadmanOptions struct {
	Target      string        // TCP host:port of the trusted monitor
	Interval    time.Duration // heartbeat probe interval (default 5s)
	GraceWindow time.Duration // continuous failure duration before triggering block (default 15s)
	AutoRecover bool          // automatically unblock after monitor comes back healthy
	OnBlock     func(reason string) error
	OnUnblock   func(reason string) error
}

type DeadmanState struct {
	Target        string    `json:"target"`
	State         string    `json:"state"` // monitoring, blocked_monitor_lost
	Blocked       bool      `json:"blocked"`
	MissedSince   time.Time `json:"missed_since,omitempty"`
	LastHealthy   time.Time `json:"last_healthy,omitempty"`
	Transitions   int       `json:"transitions"`
	LastError     string    `json:"last_error,omitempty"`
	FailedActions int       `json:"failed_actions,omitempty"`
}

// DeadmanMonitor watches a trusted monitor endpoint; if the monitor loses contact
// beyond GraceWindow, it triggers fail-closed blocking via OnBlock.
type DeadmanMonitor struct {
	opt   DeadmanOptions
	mu    sync.RWMutex
	state DeadmanState
}

func NewDeadmanMonitor(opt DeadmanOptions) (*DeadmanMonitor, error) {
	if opt.Target == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if opt.Interval <= 0 {
		opt.Interval = 5 * time.Second
	}
	if opt.GraceWindow <= 0 {
		opt.GraceWindow = 15 * time.Second
	}
	return &DeadmanMonitor{
		opt: opt,
		state: DeadmanState{
			Target: opt.Target,
			State:  "monitoring",
		},
	}, nil
}

func (m *DeadmanMonitor) State() DeadmanState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

func (m *DeadmanMonitor) probe(ctx context.Context) bool {
	d := net.Dialer{Timeout: min(m.opt.Interval, 3*time.Second)}
	c, err := d.DialContext(ctx, "tcp", m.opt.Target)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func (m *DeadmanMonitor) Run(ctx context.Context) error {
	ticker := time.NewTicker(m.opt.Interval)
	defer ticker.Stop()

	checkOnce := func() {
		now := time.Now().UTC()
		ok := m.probe(ctx)
		m.mu.Lock()
		if ok {
			m.state.LastHealthy = now
			m.state.MissedSince = time.Time{}
			needUnblock := m.state.Blocked && m.opt.AutoRecover
			m.mu.Unlock()
			if needUnblock {
				var cbErr error
				if m.opt.OnUnblock != nil {
					cbErr = m.opt.OnUnblock("MONITOR_RECOVERED")
				}
				m.mu.Lock()
				if cbErr != nil {
					m.state.LastError = cbErr.Error()
					m.state.FailedActions++
				} else {
					m.state.Blocked = false
					m.state.State = "monitoring"
					m.state.Transitions++
					m.state.LastError = ""
				}
				m.mu.Unlock()
			}
			return
		}
		if m.state.MissedSince.IsZero() {
			m.state.MissedSince = now
		}
		needBlock := !m.state.Blocked && now.Sub(m.state.MissedSince) >= m.opt.GraceWindow
		m.mu.Unlock()
		if needBlock {
			var cbErr error
			if m.opt.OnBlock != nil {
				cbErr = m.opt.OnBlock("MONITOR_LOST")
			}
			m.mu.Lock()
			if cbErr != nil {
				m.state.LastError = cbErr.Error()
				m.state.FailedActions++
			} else {
				m.state.Blocked = true
				m.state.State = "blocked_monitor_lost"
				m.state.Transitions++
				m.state.LastError = ""
			}
			m.mu.Unlock()
		}
	}

	checkOnce()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			checkOnce()
		}
	}
}

type SupervisorOptions struct {
	Executable  string
	Args        []string
	MaxRestarts int
	Backoff     time.Duration
}

// Supervise optionally auto-restarts a child Norain process with a strict restart cap
// and exponential backoff (G13: bounded recovery, never infinite runaway loops).
func Supervise(ctx context.Context, opt SupervisorOptions) (restarts int, err error) {
	if opt.Executable == "" {
		return 0, errors.New("INVALID_ARGUMENT")
	}
	if opt.MaxRestarts <= 0 {
		opt.MaxRestarts = 5
	}
	if opt.Backoff <= 0 {
		opt.Backoff = 2 * time.Second
	}
	delay := opt.Backoff
	for restarts <= opt.MaxRestarts {
		if ctx.Err() != nil {
			return restarts, nil
		}
		cmd := exec.CommandContext(ctx, opt.Executable, opt.Args...)
		runErr := cmd.Run()
		if ctx.Err() != nil || runErr == nil {
			return restarts, nil
		}
		restarts++
		if restarts > opt.MaxRestarts {
			return restarts - 1, errors.New("RESTART_LIMIT_EXCEEDED")
		}
		select {
		case <-ctx.Done():
			return restarts, nil
		case <-time.After(delay):
		}
		if delay < 30*time.Second {
			delay *= 2
		}
	}
	return restarts, errors.New("RESTART_LIMIT_EXCEEDED")
}
