package speedtest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"slices"
	"sync"
	"time"
)

type Budget struct {
	Profile       string `json:"profile"`
	IdleEchoes    int    `json:"idle_echoes"`
	WarmupSeconds int    `json:"warmup_seconds"`
	WarmupBytes   int64  `json:"warmup_bytes"`
	SampleSeconds int    `json:"sample_seconds"`
	SampleBytes   int64  `json:"sample_bytes"` // per-direction payload cap including warmup
}

func ProfileBudget(name string) (Budget, error) {
	switch name {
	case "", "quick":
		return Budget{Profile: "quick", IdleEchoes: 20, WarmupSeconds: 1, WarmupBytes: 2 << 20, SampleSeconds: 5, SampleBytes: 32 << 20}, nil
	case "latency":
		return Budget{Profile: "latency", IdleEchoes: 20}, nil
	case "standard":
		return Budget{Profile: "standard", IdleEchoes: 100, WarmupSeconds: 2, WarmupBytes: 8 << 20, SampleSeconds: 15, SampleBytes: 256 << 20}, nil
	default:
		return Budget{}, errors.New("INVALID_ARGUMENT")
	}
}

type RTTStats struct {
	Sent       int      `json:"sent"`
	Received   int      `json:"received"`
	P50MS      *float64 `json:"p50_ms"`
	P95MS      *float64 `json:"p95_ms"`
	JitterMS   *float64 `json:"jitter_ms"`
	TimeoutPct float64  `json:"timeout_pct"`
}

type EchoSample struct {
	Seq int
	MS  float64
}

// ComputeRTT calculates P50, P95 (ceil(p*n), nil if <20 samples), and adjacent-sequence jitter.
// Duplicate or out-of-range sequence numbers are ignored so Received <= Sent and TimeoutPct >= 0.
func ComputeRTT(sent int, samples []EchoSample) RTTStats {
	if sent < 0 {
		sent = 0
	}
	seen := make(map[int]struct{}, len(samples))
	unique := make([]EchoSample, 0, min(len(samples), sent))
	for _, s := range samples {
		if s.Seq < 1 || s.Seq > sent {
			continue
		}
		if _, dup := seen[s.Seq]; dup {
			continue
		}
		seen[s.Seq] = struct{}{}
		unique = append(unique, s)
	}
	st := RTTStats{Sent: sent, Received: len(unique)}
	if sent > 0 {
		st.TimeoutPct = float64(sent-len(unique)) * 100.0 / float64(sent)
	}
	if len(unique) == 0 {
		return st
	}
	slices.SortFunc(unique, func(a, b EchoSample) int {
		if a.Seq < b.Seq {
			return -1
		}
		if a.Seq > b.Seq {
			return 1
		}
		return 0
	})
	vals := make([]float64, len(unique))
	for i, s := range unique {
		vals[i] = s.MS
	}
	slices.Sort(vals)
	p50Idx := int(math.Ceil(0.50*float64(len(vals)))) - 1
	if p50Idx < 0 {
		p50Idx = 0
	}
	p50 := round3(vals[p50Idx])
	st.P50MS = &p50
	if len(vals) >= 20 {
		p95Idx := int(math.Ceil(0.95*float64(len(vals)))) - 1
		if p95Idx >= len(vals) {
			p95Idx = len(vals) - 1
		}
		p95 := round3(vals[p95Idx])
		st.P95MS = &p95
	}
	var diffSum float64
	var pairs int
	for i := 1; i < len(unique); i++ {
		if unique[i].Seq == unique[i-1].Seq+1 {
			diffSum += math.Abs(unique[i].MS - unique[i-1].MS)
			pairs++
		}
	}
	if pairs > 0 {
		j := round3(diffSum / float64(pairs))
		st.JitterMS = &j
	}
	return st
}

// ComputeGoodput returns (Mbps, MiB/s) or (nil, nil) if duration <= 0.
func ComputeGoodput(verifiedBytes uint64, dur time.Duration) (*float64, *float64) {
	if dur <= 0 {
		return nil, nil
	}
	secs := dur.Seconds()
	mbps := round3(float64(verifiedBytes) * 8.0 / secs / 1_000_000.0)
	mibs := round3(float64(verifiedBytes) / secs / 1_048_576.0)
	return &mbps, &mibs
}

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

type Segment struct {
	PathID          string            `json:"path_id"`
	Path            string            `json:"path"` // direct, relay
	Relay           string            `json:"relay,omitempty"`
	Direction       string            `json:"direction"` // upload, download
	Receiver        string            `json:"receiver"`
	WarmupBytes     uint64            `json:"warmup_bytes,omitempty"`
	WarmupMS        int64             `json:"warmup_ms,omitempty"`
	LimitMbps       float64           `json:"limit_mbps,omitempty"`
	DurationMS      int64             `json:"duration_ms"`
	VerifiedBytes   uint64            `json:"verified_bytes"`
	GoodputMbps     *float64          `json:"goodput_mbps"`
	GoodputMiBS     *float64          `json:"goodput_mibs"`
	IdleRTT         RTTStats          `json:"idle_rtt"`
	LoadedRTT       RTTStats          `json:"loaded_rtt"`
	DatagramLossPct *float64          `json:"datagram_loss_pct"`
	Unavailable     map[string]string `json:"unavailable,omitempty"`
	EndReason       string            `json:"end_reason"`
}

type Report struct {
	SchemaVersion int       `json:"schema_version"`
	OperationID   string    `json:"operation_id"`
	Status        string    `json:"status"` // completed, partial, cancelled, dry_run
	Source        string    `json:"source"`
	Target        string    `json:"target"`
	Environment   string    `json:"environment"`
	Profile       string    `json:"profile"`
	Budget        Budget    `json:"budget"`
	Segments      []Segment `json:"segments"`
	Warnings      []string  `json:"warnings"`
	Error         any       `json:"error"`
}

type RunOptions struct {
	OperationID string
	Source      string
	Target      string
	Profile     string
	Direction   string // upload, download, both
	Path        string // direct, relay
	Relay       string
	LimitMbps   float64
	DryRun      bool
	CheckGrant  func() error
	// Optional tighter overrides for unit tests
	SampleOverride time.Duration
	BytesOverride  int64
}

// Run executes a controlled loopback-verified speedtest with receiver-side unique byte counting,
// idle & loaded RTT sampling, and optional rate limiting.
func Run(ctx context.Context, opt RunOptions) (Report, error) {
	if opt.LimitMbps < 0 || math.IsInf(opt.LimitMbps, 0) || math.IsNaN(opt.LimitMbps) {
		return Report{}, errors.New("INVALID_ARGUMENT")
	}
	budget, err := ProfileBudget(opt.Profile)
	if err != nil {
		return Report{}, err
	}
	if opt.Direction == "" {
		opt.Direction = "both"
	}
	if opt.Direction != "upload" && opt.Direction != "download" && opt.Direction != "both" {
		return Report{}, errors.New("INVALID_ARGUMENT")
	}
	if opt.Path == "" {
		opt.Path = "direct"
	}
	if opt.OperationID == "" {
		opt.OperationID = "spd-" + time.Now().UTC().Format("150405.000")
	}
	rep := Report{
		SchemaVersion: 1,
		OperationID:   opt.OperationID,
		Status:        "dry_run",
		Source:        opt.Source,
		Target:        opt.Target,
		Environment:   "isolated_loopback",
		Profile:       budget.Profile,
		Budget:        budget,
		Segments:      []Segment{},
		Warnings:      []string{"本机回环样本，仅验证调度、计时与计数口径，不代表跨机或公网性能"},
		Error:         nil,
	}
	if opt.DryRun {
		return rep, nil
	}
	if opt.CheckGrant != nil {
		if err := opt.CheckGrant(); err != nil {
			return Report{}, err
		}
	}

	dirs := []string{opt.Direction}
	if opt.Direction == "both" {
		dirs = []string{"upload", "download"}
	}
	for i, dir := range dirs {
		seg, err := runOneDirection(ctx, opt, budget, dir, i+1)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				rep.Status = "cancelled"
				rep.Error = "CANCELLED"
				return rep, errors.New("CANCELLED")
			}
			if len(rep.Segments) > 0 {
				rep.Status = "partial"
				rep.Error = err.Error()
				return rep, err
			}
			return Report{}, err
		}
		rep.Segments = append(rep.Segments, seg)
	}
	rep.Status = "completed"
	for _, seg := range rep.Segments {
		if budget.Profile != "latency" && seg.GoodputMbps == nil {
			rep.Status = "partial"
			rep.Warnings = append(rep.Warnings, "正式采样窗口未获得有效吞吐数据，请检查限速与采样预算")
			break
		}
	}
	return rep, nil
}

func runOneDirection(ctx context.Context, opt RunOptions, budget Budget, dir string, idx int) (Segment, error) {
	// Dedicated loopback data & echo channels for accurate receiver-side counting
	dataLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return Segment{}, err
	}
	defer dataLn.Close()
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return Segment{}, err
	}
	defer echoLn.Close()

	// Echo responder
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [8]byte
				for {
					if _, err := io.ReadFull(conn, buf[:]); err != nil {
						return
					}
					if _, err := conn.Write(buf[:]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// 1. Idle RTT sampling
	idleRTT := measureEchoes(ctx, echoLn.Addr().String(), budget.IdleEchoes, 0)
	if ctx.Err() != nil {
		return Segment{}, ctx.Err()
	}

	if budget.Profile == "latency" {
		receiver := opt.Target
		if dir == "download" {
			receiver = opt.Source
		}
		return Segment{
			PathID:      "path-0" + string(rune('0'+idx)),
			Path:        opt.Path,
			Relay:       opt.Relay,
			Direction:   dir,
			Receiver:    receiver,
			IdleRTT:     idleRTT,
			Unavailable: map[string]string{"goodput_mbps": "LATENCY_PROFILE_ONLY", "datagram_loss_pct": "RELIABLE_STREAM_ONLY"},
			EndReason:   "COMPLETED",
		}, nil
	}

	sampleDur := time.Duration(budget.SampleSeconds) * time.Second
	if opt.SampleOverride > 0 {
		sampleDur = min(sampleDur, opt.SampleOverride)
	}

	// Use the same connection for both windows. Reverse the data flow for
	// downloads, even though both endpoints are local to this process.
	dialer := net.Dialer{Timeout: 3 * time.Second}
	client, err := dialer.DialContext(ctx, "tcp4", dataLn.Addr().String())
	if err != nil {
		return Segment{}, err
	}
	defer client.Close()
	server, err := dataLn.Accept()
	if err != nil {
		return Segment{}, err
	}
	defer server.Close()
	stopIO := context.AfterFunc(ctx, func() {
		client.Close()
		server.Close()
	})
	defer stopIO()
	sender, sink := client, server
	receiver := opt.Target
	if dir == "download" {
		sender, sink = server, client
		receiver = opt.Source
	}
	warmupDur := min(time.Duration(budget.WarmupSeconds)*time.Second, sampleDur)
	warmup, err := runWindow(ctx, sender, sink, warmupDur, budget.WarmupBytes, opt.LimitMbps, "")
	if err != nil {
		return Segment{}, err
	}
	// Each direction's synthetic payload allowance includes warmup.
	sampleBytes := budget.SampleBytes - int64(warmup.bytes)
	if opt.BytesOverride > 0 {
		sampleBytes = min(sampleBytes, opt.BytesOverride)
	}
	sample, err := runWindow(ctx, sender, sink, sampleDur, sampleBytes, opt.LimitMbps, echoLn.Addr().String())
	if err != nil {
		return Segment{}, err
	}
	unavail := map[string]string{"datagram_loss_pct": "RELIABLE_STREAM_ONLY"}
	mbps, mibs := ComputeGoodput(sample.bytes, sample.duration)
	if sample.bytes == 0 {
		mbps, mibs = nil, nil
		unavail["goodput_mbps"] = "NO_VERIFIED_PAYLOAD"
	} else if mbps == nil {
		unavail["goodput_mbps"] = "ZERO_DURATION"
	}
	if sample.loaded.Received == 0 {
		unavail["loaded_rtt"] = "NO_SAMPLES"
	}
	reason := "BYTE_LIMIT"
	if sample.bytes < uint64(sampleBytes) {
		reason = "TIME_LIMIT"
	}
	return Segment{
		PathID:        "path-0" + string(rune('0'+idx)),
		Path:          opt.Path,
		Relay:         opt.Relay,
		Direction:     dir,
		Receiver:      receiver,
		WarmupBytes:   warmup.bytes,
		WarmupMS:      warmup.duration.Milliseconds(),
		LimitMbps:     opt.LimitMbps,
		DurationMS:    sample.duration.Milliseconds(),
		VerifiedBytes: sample.bytes,
		GoodputMbps:   mbps,
		GoodputMiBS:   mibs,
		IdleRTT:       idleRTT,
		LoadedRTT:     sample.loaded,
		Unavailable:   unavail,
		EndReason:     reason,
	}, nil
}

type windowResult struct {
	bytes    uint64
	duration time.Duration
	loaded   RTTStats
}

// Each window starts on the receiver's monotonic clock. A zero frame separates
// consecutive windows so buffered warmup traffic cannot enter the sample.
func runWindow(ctx context.Context, sender, sink net.Conn, duration time.Duration, maxBytes int64, limit float64, echoAddr string) (windowResult, error) {
	var result windowResult
	var probes sync.WaitGroup
	var hdr [8]byte
	payload := make([]byte, 32768)
	start := time.Now()
	deadline := start.Add(duration)
	loadCtx, stopLoad := context.WithDeadline(ctx, deadline)
	defer stopLoad()
	// Allow only framing and drain after the cutoff. No formal payload received
	// after the cutoff contributes to goodput.
	_ = sink.SetReadDeadline(deadline.Add(500 * time.Millisecond))
	writer := make(chan error, 1)
	go func() {
		err := sendWindow(ctx, sender, start, duration, maxBytes, limit)
		if err != nil {
			sender.Close()
		}
		writer <- err
	}()

	var readErr error
	for want := uint32(1); ; want++ {
		if _, readErr = io.ReadFull(sink, hdr[:]); readErr != nil {
			break
		}
		seq := binary.BigEndian.Uint32(hdr[:4])
		size := binary.BigEndian.Uint32(hdr[4:])
		if seq == 0 && size == 0 {
			break
		}
		if seq != want || size == 0 || size > uint32(len(payload)) {
			readErr = errors.New("INVALID_FRAME")
			break
		}
		if _, readErr = io.ReadFull(sink, payload[:size]); readErr != nil {
			break
		}
		if echoAddr != "" && !time.Now().Before(deadline) {
			continue
		}
		if echoAddr != "" && result.bytes == 0 {
			probes.Go(func() {
				result.loaded = measureEchoes(loadCtx, echoAddr, 0, 50*time.Millisecond)
			})
		}
		result.bytes += uint64(size)
	}
	result.duration = min(time.Since(start), duration)
	stopLoad()
	if readErr != nil {
		sink.Close()
	}
	writeErr := <-writer
	probes.Wait()
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if writeErr != nil {
		return result, writeErr
	}
	return result, readErr
}

func sendWindow(ctx context.Context, conn net.Conn, start time.Time, duration time.Duration, maxBytes int64, limit float64) error {
	deadline := start.Add(duration)
	_ = conn.SetWriteDeadline(deadline)
	var frame [8 + 32768]byte
	chunk := int64(len(frame) - 8)
	if limit > 0 {
		// At low rates a full frame could cost minutes. Pace at most 20 ms
		// of payload at a time, with a minimum granularity of one byte.
		chunk = int64(max(1.0, min(float64(chunk), limit*2500)))
	}
	var sent int64
	for seq := uint32(1); sent < maxBytes; seq++ {
		n := min(chunk, maxBytes-sent)
		if limit > 0 {
			// Cap in floating point before converting to Duration so even an
			// extremely small positive limit cannot overflow the timer.
			dueNS := math.Ceil(float64(sent+n) * 8000 / limit)
			due := start.Add(time.Duration(min(dueNS, float64(duration))))
			if delay := time.Until(due); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			break
		}
		binary.BigEndian.PutUint32(frame[:4], seq)
		binary.BigEndian.PutUint32(frame[4:8], uint32(n))
		if _, err := conn.Write(frame[:8+n]); err != nil {
			return err
		}
		sent += n
	}
	_ = conn.SetWriteDeadline(deadline.Add(500 * time.Millisecond))
	var end [8]byte
	_, err := conn.Write(end[:])
	return err
}

// A zero count samples until the load ends. Sent counts actual requests, not
// successful replies, so missing responses remain visible in the timeout rate.
func measureEchoes(ctx context.Context, addr string, count int, interval time.Duration) RTTStats {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return RTTStats{}
	}
	defer conn.Close()
	stopIO := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopIO()
	var out []EchoSample
	var buf [8]byte
	var ticker *time.Ticker
	if interval > 0 {
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
	}
	sent := 0
	for i := 1; count == 0 || i <= count; i++ {
		if i > 1 && ticker != nil {
			select {
			case <-ctx.Done():
				return ComputeRTT(sent, out)
			case <-ticker.C:
			}
		}
		if ctx.Err() != nil {
			break
		}
		binary.BigEndian.PutUint64(buf[:], uint64(i))
		t0 := time.Now()
		_ = conn.SetDeadline(t0.Add(500 * time.Millisecond))
		if _, err := conn.Write(buf[:]); err != nil {
			break
		}
		sent++
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			if ctx.Err() != nil {
				sent-- // A probe cut short by the end marker did not time out.
			}
			break
		}
		if binary.BigEndian.Uint64(buf[:]) == uint64(i) {
			out = append(out, EchoSample{Seq: i, MS: float64(time.Since(t0).Microseconds()) / 1000.0})
		}
	}
	return ComputeRTT(sent, out)
}
