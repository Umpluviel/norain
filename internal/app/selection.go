package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"norain.local/norain/internal/proxy"
)

const fastest = proxy.AutoExit

type sample struct {
	// Bind a successful probe to this exact address and authorization.
	// An exit that was withdrawn and reissued needs a fresh measurement.
	measured         proxy.Exit
	Checked          time.Time
	Reachable        int
	LatencyMS, KiBps int64
	score            int64
}
type candidate struct {
	x    proxy.Exit
	name string
	sample
}
type selector struct {
	mu              sync.Mutex
	measurements    map[string]sample
	current, reason string
	preferUntil     time.Time
	cancel          context.CancelFunc
}

func newSelector() *selector {
	return &selector{measurements: map[string]sample{}}
}

// Probe the actual authenticated exit. No default HTTP transport, redirects,
// local name resolution or direct dial is allowed on this path.
func (a *Runtime) probe(ctx context.Context, x proxy.Exit) sample {
	return measure(ctx, func(ctx context.Context, network, address string) (net.Conn, error) {
		return x.Dial(ctx, a.node.Tunnel, "tcp", address)
	})
}

var targets = []string{"https://speed.cloudflare.com/__down?bytes=65536", "https://www.apple.com/favicon.ico"}

func measure(parent context.Context, dial func(context.Context, string, string) (net.Conn, error)) sample {
	return measureTargets(parent, dial, targets)
}

func measureTargets(parent context.Context, dial func(context.Context, string, string) (net.Conn, error), targets []string) sample {
	type result struct{ ms, rate int64 }
	ch := make(chan result, len(targets))
	for _, url := range targets {
		go func() {
			var r result
			defer func() { ch <- r }()
			ctx, cancel := context.WithTimeout(parent, 6*time.Second)
			defer cancel()
			tr := &http.Transport{DialContext: dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768}
			defer tr.CloseIdleConnections()
			start := time.Now()
			req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
			res, err := tr.RoundTrip(req)
			if err != nil {
				return
			}
			defer res.Body.Close()
			if res.StatusCode != 200 {
				return
			}
			first := time.Since(start)
			size, err := io.Copy(io.Discard, io.LimitReader(res.Body, 65536))
			if err != nil || size < 4096 {
				return
			}
			r = result{max(1, first.Milliseconds()), max(1, int64(float64(size)/1024/time.Since(start).Seconds()))}
		}()
	}
	s := sample{Checked: time.Now()}
	for range targets {
		r := <-ch
		if r.rate == 0 {
			continue
		}
		s.Reachable++
		s.LatencyMS += r.ms
		s.KiBps += r.rate
	}
	if s.Reachable > 0 {
		s.LatencyMS /= int64(s.Reachable)
		s.KiBps /= int64(s.Reachable)
		s.score = s.LatencyMS + 64000/s.KiBps
	}
	return s
}
func (a *Runtime) available() []candidate {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var list []candidate
	for _, m := range a.r.Members {
		rec, ok := a.exits[m.ID()]
		if ok && rec.state == "ready" && time.Since(rec.at) < 10*time.Second {
			list = append(list, candidate{x: rec.exit, name: m.Name})
		}
	}
	return list
}
func (s *selector) refresh(ctx context.Context, a *Runtime) {
	list := a.available()
	var wg sync.WaitGroup
	limit := make(chan struct{}, 6)
	for _, item := range list {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case limit <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-limit }()
			m := a.probe(ctx, item.x)
			m.measured = item.x
			if ctx.Err() == nil {
				s.mu.Lock()
				s.measurements[item.x.ID] = m
				s.mu.Unlock()
			}
		}()
	}
	wg.Wait()
	s.rank(a.available())
}
func (s *selector) rank(list []candidate) []candidate {
	s.mu.Lock()
	defer s.mu.Unlock()
	var live []candidate
	for _, item := range list {
		m := s.measurements[item.x.ID]
		if m.measured != item.x || m.Reachable == 0 || time.Since(m.Checked) > 150*time.Second {
			continue
		}
		item.sample = m
		live = append(live, item)
	}
	slices.SortStableFunc(live, func(a, b candidate) int {
		if a.Reachable != b.Reachable {
			return b.Reachable - a.Reachable
		}
		return int(a.score - b.score)
	})
	if len(live) == 0 {
		s.current = ""
		s.preferUntil = time.Time{}
		s.reason = "无可用出口，需代理的流量已阻止"
		return nil
	}
	// Require a measurable win to avoid churn on a noisy path.
	for i, v := range live {
		closeScore := v.Reachable == live[0].Reachable && v.score*100 <= live[0].score*110
		if v.x.ID == s.current && (time.Now().Before(s.preferUntil) || closeScore) {
			live[0], live[i] = live[i], live[0]
			break
		}
	}
	best := live[0]
	if s.current != best.x.ID {
		if s.current != "" {
			s.reason = "故障或评分变化，重选"
		} else {
			s.reason = "按可达性、延迟和吞吐选择"
		}
		s.current = best.x.ID
		s.preferUntil = time.Time{}
	}
	return live
}
func (s *selector) run(ctx context.Context, a *Runtime) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	next := time.Now().Add(90 * time.Second)
	previous := a.available()
	if len(previous) > 0 && len(s.rank(previous)) == 0 {
		s.refresh(ctx, a)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		list := a.available()
		changed := !slices.EqualFunc(previous, list, func(a, b candidate) bool { return a.x == b.x })
		previous = list
		ranked := s.rank(list)
		if len(list) == 0 {
			continue
		}
		if len(ranked) < len(list) && time.Until(next) > 15*time.Second {
			next = time.Now().Add(15 * time.Second)
		}
		if !changed && time.Now().Before(next) {
			continue
		}
		s.refresh(ctx, a)
		next = time.Now().Add(90 * time.Second)
	}
}
func (s *selector) dial(ctx context.Context, a *Runtime, proto, target string) (net.Conn, error) {
	list := s.rank(a.available())
	if len(list) == 0 {
		return nil, errors.New("无已测通的授权出口，阻止代理流量")
	}
	var last error
	for i, v := range list {
		// Authorization can change while another exit is timing out.
		if current, ok := a.lookup(v.x.ID); !ok || current != v.x {
			last = errors.New("出口授权已更新，等待重新验证")
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		limit := time.Second * 5
		if deadline, ok := ctx.Deadline(); ok {
			limit = min(limit, time.Until(deadline)/time.Duration(len(list)-i))
		}
		sub, cancel := context.WithTimeout(ctx, limit)
		c, err := v.x.Dial(sub, a.node.Tunnel, proto, target)
		cancel()
		if err == nil {
			if i > 0 {
				s.mu.Lock()
				if s.current == list[0].x.ID {
					s.current = v.x.ID
					s.reason = list[0].name + " 目标连接失败，切换至 " + v.name
					// A failure can be destination-specific. Keep the previous
					// exit as a backup for hosts only it can reach.
					s.preferUntil = time.Now().Add(15 * time.Second)
				}
				s.mu.Unlock()
			}
			return c, nil
		}
		last = err
	}
	return nil, fmt.Errorf("可用出口均未连通目标，未转直连: %w", last)
}
func (s *selector) describe(a *Runtime, snap *Snapshot) {
	available := a.available()
	live := s.rank(available)
	s.mu.Lock()
	defer s.mu.Unlock()
	snap.SelectionReason = s.reason
	if len(live) > 0 {
		v := live[0]
		snap.SelectedExit = v.name
		snap.SelectionReason += fmt.Sprintf(" · %d/%d 可达 · %d ms · %d KiB/s", v.Reachable, len(targets), v.LatencyMS, v.KiBps)
	}
	for i := range snap.Exits {
		x := &snap.Exits[i]
		m := s.measurements[x.ID]
		if !slices.ContainsFunc(available, func(c candidate) bool { return c.x == m.measured }) {
			continue
		}
		x.Reachable = m.Reachable
		x.LatencyMS = m.LatencyMS
		x.KiBps = m.KiBps
		x.Checked = m.Checked
	}
}
