package app

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"norain.local/norain/internal/nrp"
)

// ExitSelection describes where the next stream will be sent. Existing
// streams remain pinned and are accounted for under their actual exit.
type ExitSelection struct {
	Primary      string `json:"primary"`
	Backup       string `json:"backup"`
	Selected     string `json:"selected,omitempty"`
	State        string `json:"state"`
	Reason       string `json:"reason,omitempty"`
	FailAfter    int    `json:"fail_after_seconds"`
	RecoverAfter int    `json:"recover_after_seconds"`
	Switches     uint64 `json:"switches"`
}

type exitPair struct {
	mu                   sync.Mutex
	status               ExitSelection
	home                 string
	since, last          time.Time
	authorized, onBackup bool
	revision             uint64
}

func hasExitOptions(opts map[string]string) bool {
	for _, k := range []string{"--on-failure", "--backup-exit", "--backup-home", "--fail-after", "--recover-after"} {
		if opts[k] != "" {
			return true
		}
	}
	return false
}

func planExitPair(role string, opts map[string]string, p forwardPlan) (*exitPair, error) {
	invalid := errors.New("INVALID_ARGUMENT")
	if opts["--on-failure"] == "block" && opts["--backup-exit"] == "" && opts["--backup-home"] == "" && opts["--fail-after"] == "" && opts["--recover-after"] == "" {
		return nil, nil
	}
	primary, backup := p.options.RemoteEndpoint, opts["--backup-exit"]
	if opts["--on-failure"] != "backup" || p.options.Transport != "tcp" || p.udp || p.options.Routes != nil || !nrp.ValidDeviceID(primary) || !nrp.ValidDeviceID(backup) || primary == backup {
		return nil, invalid
	}
	seconds := func(key string, fallback int) int {
		s := opts[key]
		if s == "" {
			return fallback
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 3600 || strconv.Itoa(n) != s {
			return 0
		}
		return n
	}
	f, r := seconds("--fail-after", 5), seconds("--recover-after", 30)
	if f == 0 || r == 0 {
		return nil, invalid
	}
	home := opts["--backup-home"]
	if home != "" {
		for _, mod := range []string{"mesh", "proxy"} {
			if err := checkModuleEnabled(role, mod, map[string]string{"--home": home}); err != nil {
				return nil, err
			}
		}
	}
	return &exitPair{home: home, status: ExitSelection{Primary: primary, Backup: backup, State: "checking", FailAfter: f, RecoverAfter: r}}, nil
}

func (p *exitPair) snapshot() *ExitSelection {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.status
	return &v
}

func probeReason(err error) string {
	if err == nil {
		return ""
	}
	switch err.Error() {
	case "LOCAL_NODE_UNAVAILABLE", "IDENTITY_MISMATCH", "EXIT_HANDSHAKE_FAILED", "POLICY_DENIED", "GRANT_REQUIRED", "INCOMPATIBLE", "EXIT_OFFLINE":
		return err.Error()
	}
	return "CONTROL_UNAVAILABLE"
}

// sample runs on one monitor goroutine. Never hold the status lock while
// waiting for the other node. No target or application bytes enter a probe.
func (p *exitPair) sample(now time.Time, primaryErr error, checkBackup func() error, revision uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.revision != revision {
		return
	}
	s := &p.status
	if now.Sub(p.last) > 6*time.Second {
		p.since = time.Time{}
	}
	p.last = now
	s.Reason = probeReason(primaryErr)
	selectExit := func(backup bool) {
		if backup != p.onBackup {
			s.Switches++
			p.onBackup = backup
		}
		if backup {
			s.Selected = s.Backup
			s.State = "backup"
		} else {
			s.Selected = s.Primary
			s.State = "primary"
		}
	}
	if primaryErr == nil {
		p.authorized = true
		if !p.onBackup {
			p.since = time.Time{}
			selectExit(false)
			return
		}
		if p.since.IsZero() {
			p.since = now
		}
		if now.Sub(p.since) >= time.Duration(s.RecoverAfter)*time.Second {
			p.since = time.Time{}
			selectExit(false)
			return
		}
	} else if errors.Is(primaryErr, nrp.ErrExitOffline) && p.authorized {
		if !p.onBackup {
			if p.since.IsZero() {
				p.since = now
			}
			if now.Sub(p.since) < time.Duration(s.FailAfter)*time.Second {
				s.Selected = ""
				s.State = "waiting"
				return
			}
		} else {
			p.since = time.Time{}
		}
	} else {
		p.since = time.Time{}
		p.authorized = false
		s.Selected = ""
		s.State = "blocked"
		return
	}
	p.mu.Unlock()
	backupErr := checkBackup()
	p.mu.Lock()
	if p.revision != revision {
		return
	}
	if backupErr != nil {
		s.Selected = ""
		s.State = "blocked"
		s.Reason = "BACKUP_" + probeReason(backupErr)
		return
	}
	selectExit(true)
	if primaryErr == nil {
		s.State = "recovering"
	} else {
		p.since = time.Time{}
	}
}

func (p *exitPair) monitor(ctx context.Context, primary, backup *nrp.ExitClient) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for ctx.Err() == nil {
			p.mu.Lock()
			revision := p.revision
			p.mu.Unlock()
			err := primary.CheckTCPExit(ctx)
			if ctx.Err() != nil {
				return
			}
			p.sample(time.Now(), err, func() error { return backup.CheckTCPExit(ctx) }, revision)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (p forwardPlan) pairDialer(primary, backup *nrp.ExitClient) func(context.Context, string) (net.Conn, string, error) {
	return func(ctx context.Context, target string) (net.Conn, string, error) {
		s := p.pair.snapshot()
		if s.Selected == "" {
			code := "TARGET_UNAVAILABLE"
			switch s.Reason {
			case "POLICY_DENIED", "GRANT_REQUIRED", "BACKUP_POLICY_DENIED", "BACKUP_GRANT_REQUIRED":
				code = "POLICY_DENIED"
			}
			if strings.HasPrefix(s.Reason, "BACKUP_") {
				return nil, s.Backup, errors.New(code)
			}
			return nil, s.Primary, errors.New(code)
		}
		x := primary
		if s.Selected == s.Backup {
			x = backup
		}
		c, err := p.dial(ctx, target, p.lookup, x.DialTCP)
		if err != nil && (err.Error() == "GRANT_REQUIRED" || err.Error() == "IDENTITY_MISMATCH") {
			p.pair.reject(s.Selected, err)
		}
		return c, s.Selected, err
	}
}

// A stream may observe a withdrawal before a concurrent probe returns.
// Ignore that probe and require a fresh authorization before resuming.
func (p *exitPair) reject(id string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revision++
	s := &p.status
	if id == s.Primary {
		p.authorized = false
		p.since = time.Time{}
		s.Reason = probeReason(err)
	} else if s.Selected == s.Backup {
		s.Reason = "BACKUP_" + probeReason(err)
	} else {
		return
	}
	s.Selected = ""
	s.State = "blocked"
}
