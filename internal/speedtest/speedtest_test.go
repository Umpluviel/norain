package speedtest

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func TestDS06MetricFormulas(t *testing.T) {
	// Spec example: 26,214,400 bytes in 5s = 41.943 Mbps and 5.00 MiB/s
	mbps, mibs := ComputeGoodput(26214400, 5*time.Second)
	if mbps == nil || mibs == nil || math.Abs(*mbps-41.943) > 0.01 || math.Abs(*mibs-5.0) > 0.01 {
		t.Fatalf("goodput mismatch: mbps=%v mibs=%v", mbps, mibs)
	}
	// Zero duration returns nil (never divides by zero or fakes 0)
	if z1, z2 := ComputeGoodput(1024, 0); z1 != nil || z2 != nil {
		t.Fatalf("expected nil for zero duration, got %v %v", z1, z2)
	}
	// < 20 samples -> P95 must be nil
	few := []EchoSample{{1, 10}, {2, 12}, {3, 14}}
	rFew := ComputeRTT(3, few)
	if rFew.P50MS == nil || *rFew.P50MS != 12 || rFew.P95MS != nil || rFew.JitterMS == nil || *rFew.JitterMS != 2 {
		t.Fatalf("unexpected few-sample RTT: %+v", rFew)
	}
	// 20 samples -> P95 computed at ceil(0.95*20)=19th item
	twenty := make([]EchoSample, 20)
	for i := 0; i < 20; i++ {
		twenty[i] = EchoSample{Seq: i + 1, MS: float64(i + 1)}
	}
	r20 := ComputeRTT(20, twenty)
	if r20.P95MS == nil || *r20.P95MS != 19 {
		t.Fatalf("expected P95=19, got %+v", r20)
	}
}

func TestDS01ToDS09RunModes(t *testing.T) {
	// Dry-run returns budget with zero network I/O
	dry, err := Run(context.Background(), RunOptions{
		Source:    "C1",
		Target:    "S1",
		Profile:   "quick",
		Direction: "both",
		DryRun:    true,
	})
	if err != nil || dry.Status != "dry_run" || len(dry.Segments) != 0 {
		t.Fatalf("unexpected dry run: %+v err=%v", dry, err)
	}

	// Denied grant produces zero test payload
	if _, err := Run(context.Background(), RunOptions{
		Source:     "C1",
		Target:     "C2",
		Profile:    "quick",
		CheckGrant: func() error { return errors.New("GRANT_REQUIRED") },
	}); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED, got %v", err)
	}

	// Pace the loopback fixture so a short sample cannot fit within one
	// monotonic clock tick. Zero-duration samples remain invalid in Run.
	rep, err := Run(context.Background(), RunOptions{
		Source:         "C1",
		Target:         "S1",
		Profile:        "quick",
		Direction:      "both",
		SampleOverride: 250 * time.Millisecond,
		BytesOverride:  2 << 20,
		LimitMbps:      512,
	})
	if err != nil || rep.Status != "completed" || len(rep.Segments) != 2 {
		t.Fatalf("speedtest failed: %+v err=%v", rep, err)
	}
	for _, seg := range rep.Segments {
		if seg.DurationMS <= 0 || seg.GoodputMbps == nil || *seg.GoodputMbps <= 0 || seg.VerifiedBytes == 0 || seg.DatagramLossPct != nil || seg.Unavailable["datagram_loss_pct"] != "RELIABLE_STREAM_ONLY" {
			t.Fatalf("invalid segment metrics: %+v", seg)
		}
	}
}

func TestS12DuplicateEchoSeqs(t *testing.T) {
	// Duplicate sequence numbers and out-of-range sequence numbers must never make received > sent or timeout_pct < 0.
	samples := []EchoSample{
		{Seq: 1, MS: 10},
		{Seq: 1, MS: 12},
		{Seq: 2, MS: 20},
		{Seq: 2, MS: 25},
		{Seq: 0, MS: 5},
		{Seq: 99, MS: 5},
	}
	st := ComputeRTT(2, samples)
	if st.Received > st.Sent || st.Received != 2 {
		t.Fatalf("expected received=2 (<= sent=2), got %+v", st)
	}
	if st.TimeoutPct < 0 || st.TimeoutPct != 0 {
		t.Fatalf("expected timeout_pct=0 (>=0), got %+v", st)
	}
	if st.P50MS == nil || st.JitterMS == nil || *st.JitterMS != 10 {
		t.Fatalf("unexpected RTT stats for deduplicated samples: %+v", st)
	}

	// Only 1 unique valid seq out of 4 sent, repeated 3 times => received=1, timeout_pct=75%.
	dupOnly := []EchoSample{
		{Seq: 1, MS: 10},
		{Seq: 1, MS: 11},
		{Seq: 1, MS: 12},
	}
	st2 := ComputeRTT(4, dupOnly)
	if st2.Received != 1 || st2.Received > st2.Sent {
		t.Fatalf("expected received=1 <= sent=4, got %+v", st2)
	}
	if st2.TimeoutPct != 75.0 || st2.TimeoutPct < 0 {
		t.Fatalf("expected timeout_pct=75.0, got %+v", st2)
	}
}

func TestS12RateLimitContextCancellation(t *testing.T) {
	// Very low LimitMbps would sleep for hundreds of seconds if time.Sleep ignored ctx.Done().
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	start := time.Now()
	rep, err := Run(ctx, RunOptions{
		Source:         "C1",
		Target:         "S1",
		Profile:        "quick",
		Direction:      "upload",
		LimitMbps:      0.001,
		SampleOverride: 10 * time.Second,
		BytesOverride:  1 << 20,
	})
	elapsed := time.Since(start)
	if err == nil || rep.Status != "cancelled" {
		t.Fatalf("expected cancelled speedtest, got status=%q err=%v", rep.Status, err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("rate-limit wait did not respect ctx.Done(); took %v", elapsed)
	}
}
