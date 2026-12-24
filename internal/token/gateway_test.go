package token

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestG16MockTokenGateway(t *testing.T) {
	// 1. Disabled by default: refuses to listen
	dis, err := NewGateway(Config{Enabled: false}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := dis.Serve(context.Background(), nil); err == nil || err.Error() != "DISABLED" {
		t.Fatalf("expected DISABLED when enabled=false, got %v", err)
	}

	// 2. Enabled mock gateway
	up := &MockUpstream{FailModel: "bad-model", ChunkDelay: 20 * time.Millisecond}
	gw, err := NewGateway(Config{
		Enabled:       true,
		Listen:        "127.0.0.1:0",
		CallerToken:   "caller-tok",
		UpstreamKey:   "SUPER-SECRET-UPSTREAM-KEY-999",
		AllowedModels: []string{"mock-small", "mock-stream", "bad-model"},
		QuotaTokens:   17,
		MaxConcurrent: 2,
	}, up)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	go gw.Serve(ctx, func(a string) { ready <- a })
	defer cancel()
	addr := <-ready
	baseURL := "http://" + addr + "/v1/completions"

	post := func(c context.Context, body string, idem string) (*http.Response, string) {
		req, _ := http.NewRequestWithContext(c, http.MethodPost, baseURL, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer caller-tok")
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err.Error()
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// Normal completion + idempotency key prevents duplicate upstream call
	r1, b1 := post(context.Background(), `{"model":"mock-small","prompt":"hello world"}`, "idem-1")
	if r1.StatusCode != 200 || strings.Contains(b1, "SUPER-SECRET-UPSTREAM-KEY-999") {
		t.Fatalf("normal completion failed: %d %s", r1.StatusCode, b1)
	}
	r2, b2 := post(context.Background(), `{"model":"mock-small","prompt":"hello world"}`, "idem-1")
	if r2.StatusCode != 200 || !strings.Contains(b2, `"replayed":true`) || up.Calls.Load() != 1 {
		t.Fatalf("idempotency replay failed: calls=%d body=%s", up.Calls.Load(), b2)
	}

	// Streaming SSE response
	r3, b3 := post(context.Background(), `{"model":"mock-stream","prompt":"stream test","stream":true}`, "")
	if r3.StatusCode != 200 || !strings.Contains(b3, "data: mock-") || !strings.Contains(b3, "data: done") {
		t.Fatalf("stream failed: %d %s", r3.StatusCode, b3)
	}

	// Upstream failure sanitized (never leaks upstream key)
	r4, b4 := post(context.Background(), `{"model":"bad-model","prompt":"fail"}`, "")
	if r4.StatusCode != 502 || strings.Contains(b4, "SUPER-SECRET-UPSTREAM-KEY-999") {
		t.Fatalf("upstream failure not sanitized: %d %s", r4.StatusCode, b4)
	}

	// Client cancel releases concurrency slot and quota reservation
	cctx, ccancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	_, _ = post(cctx, `{"model":"mock-stream","prompt":"cancel","stream":true}`, "")
	ccancel()
	time.Sleep(40 * time.Millisecond)
	if gw.Metrics().Active != 0 {
		t.Fatalf("concurrency slot leaked after cancel: %+v", gw.Metrics())
	}

	// Quota exceeded (15 tokens total; already used 6 + 6 = 12, next brings over 15, subsequent rejected with 429)
	_, _ = post(context.Background(), `{"model":"mock-small","prompt":"one two three"}`, "")
	rQ, _ := post(context.Background(), `{"model":"mock-small","prompt":"over quota"}`, "")
	if rQ.StatusCode != 429 {
		t.Fatalf("expected 429 QUOTA_EXCEEDED, got %d (metrics=%+v)", rQ.StatusCode, gw.Metrics())
	}

	// Usage endpoint never leaks secrets
	uResp, err := http.Get("http://" + addr + "/v1/usage")
	if err != nil {
		t.Fatal(err)
	}
	uBytes, _ := io.ReadAll(uResp.Body)
	uResp.Body.Close()
	if bytes.Contains(uBytes, []byte("SUPER-SECRET")) {
		t.Fatal("upstream key leaked in /v1/usage")
	}
	var m Metering
	if err := json.Unmarshal(uBytes, &m); err != nil || m.TotalTokens == 0 {
		t.Fatalf("invalid usage metering: %s", string(uBytes))
	}
}

type slowUpstream struct {
	MockUpstream
	delay time.Duration
}

func (s *slowUpstream) Complete(ctx context.Context, req Request) (Response, error) {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return Response{}, ctx.Err()
	}
	resp, err := s.MockUpstream.Complete(ctx, req)
	if err == nil && req.MaxTokens > 0 {
		resp.PromptTokens = 2
		resp.CompletionTokens = req.MaxTokens - 2
		resp.TotalTokens = req.MaxTokens
	}
	return resp, err
}

func TestT11ConcurrentIdempotency(t *testing.T) {
	up := &slowUpstream{delay: 50 * time.Millisecond}
	gw, err := NewGateway(Config{
		Enabled:       true,
		Listen:        "127.0.0.1:0",
		CallerToken:   "tok",
		AllowedModels: []string{"mock-small"},
		QuotaTokens:   100,
		MaxConcurrent: 10,
	}, up)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go gw.Serve(ctx, func(a string) { ready <- a })
	addr := <-ready

	const N = 10
	var wg sync.WaitGroup
	ids := make([]string, N)
	replayed := make([]bool, N)
	statuses := make([]int, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/completions", strings.NewReader(`{"model":"mock-small","prompt":"concurrent idem"}`))
			req.Header.Set("Authorization", "Bearer tok")
			req.Header.Set("Idempotency-Key", "same-key-99")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("req %d failed: %v", idx, err)
				return
			}
			defer resp.Body.Close()
			statuses[idx] = resp.StatusCode
			var out Response
			_ = json.NewDecoder(resp.Body).Decode(&out)
			ids[idx] = out.ID
			replayed[idx] = out.Replayed
		}(i)
	}
	wg.Wait()

	if up.Calls.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream call for concurrent same Idempotency-Key, got %d", up.Calls.Load())
	}
	if gw.Metrics().Requests != 1 {
		t.Fatalf("expected 1 metered request, got %d", gw.Metrics().Requests)
	}
	replayCount := 0
	for i := 0; i < N; i++ {
		if statuses[i] != 200 || ids[i] != ids[0] || ids[i] == "" {
			t.Fatalf("unexpected response at %d: status=%d id=%q", i, statuses[i], ids[i])
		}
		if replayed[i] {
			replayCount++
		}
	}
	if replayCount != N-1 {
		t.Fatalf("expected %d replayed responses, got %d", N-1, replayCount)
	}
}

func TestT12ConcurrentQuotaHardLimit(t *testing.T) {
	up := &slowUpstream{delay: 30 * time.Millisecond}
	gw, err := NewGateway(Config{
		Enabled:       true,
		Listen:        "127.0.0.1:0",
		CallerToken:   "tok",
		AllowedModels: []string{"mock-small"},
		QuotaTokens:   20,
		MaxConcurrent: 10,
	}, up)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go gw.Serve(ctx, func(a string) { ready <- a })
	addr := <-ready

	const N = 8
	var wg sync.WaitGroup
	codes := make(chan int, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/completions", strings.NewReader(`{"model":"mock-small","prompt":"quota test","max_tokens":8}`))
			req.Header.Set("Authorization", "Bearer tok")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				codes <- 0
				return
			}
			resp.Body.Close()
			codes <- resp.StatusCode
		}()
	}
	wg.Wait()
	close(codes)

	var okCnt, quotaCnt int
	for c := range codes {
		if c == 200 {
			okCnt++
		} else if c == 429 {
			quotaCnt++
		}
	}
	if okCnt != 2 || quotaCnt != N-2 {
		t.Fatalf("expected 2 allowed (16<=20) and %d rejected (429), got ok=%d 429=%d", N-2, okCnt, quotaCnt)
	}
	if gw.Metrics().TotalTokens > 20 {
		t.Fatalf("hard quota exceeded: used=%d > 20", gw.Metrics().TotalTokens)
	}
}

func TestS05HardQuotaWithRealMockUpstream(t *testing.T) {
	// Quota=5 with 2-word prompt and max_tokens=1 using REAL MockUpstream must never exceed 5.
	up := &MockUpstream{}
	gw, err := NewGateway(Config{
		Enabled:       true,
		Listen:        "127.0.0.1:0",
		CallerToken:   "tok",
		AllowedModels: []string{"mock-small"},
		QuotaTokens:   5,
		MaxConcurrent: 4,
	}, up)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go gw.Serve(ctx, func(a string) { ready <- a })
	addr := <-ready

	doReq := func(body string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/completions", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("http request failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, b
	}

	// First request: 2-word prompt + max_tokens=1 => total budget 3 <= 5, allowed and billed 3.
	r1, b1 := doReq(`{"model":"mock-small","prompt":"hello world","max_tokens":1}`)
	if r1.StatusCode != 200 {
		t.Fatalf("expected 200 for 3<=5 budget, got %d: %s", r1.StatusCode, string(b1))
	}
	var out Response
	if err := json.Unmarshal(b1, &out); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if out.TotalTokens != 3 || out.PromptTokens != 2 || out.CompletionTokens != 1 {
		t.Fatalf("expected 2+1=3 tokens, got %+v", out)
	}
	if gw.Metrics().TotalTokens > 5 {
		t.Fatalf("hard quota exceeded: used=%d > 5", gw.Metrics().TotalTokens)
	}

	// Second request: 3 already used + 3 needed = 6 > 5 => must be rejected with 429.
	r2, _ := doReq(`{"model":"mock-small","prompt":"hello world","max_tokens":1}`)
	if r2.StatusCode != 429 {
		t.Fatalf("expected 429 QUOTA_EXCEEDED on second request, got %d (metrics=%+v)", r2.StatusCode, gw.Metrics())
	}
	if gw.Metrics().TotalTokens != 3 {
		t.Fatalf("expected total tokens to remain 3, got %d", gw.Metrics().TotalTokens)
	}

	// Fresh gateway with quota=5: 5-word prompt + max_tokens=1 => budget 6 > 5 => rejected upfront.
	gw2, err := NewGateway(Config{
		Enabled:       true,
		Listen:        "127.0.0.1:0",
		CallerToken:   "tok",
		AllowedModels: []string{"mock-small"},
		QuotaTokens:   5,
		MaxConcurrent: 4,
	}, &MockUpstream{})
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ready2 := make(chan string, 1)
	go gw2.Serve(ctx2, func(a string) { ready2 <- a })
	addr2 := <-ready2

	reqOver, _ := http.NewRequest(http.MethodPost, "http://"+addr2+"/v1/completions", strings.NewReader(`{"model":"mock-small","prompt":"one two three four five","max_tokens":1}`))
	reqOver.Header.Set("Authorization", "Bearer tok")
	respOver, err := http.DefaultClient.Do(reqOver)
	if err != nil {
		t.Fatal(err)
	}
	respOver.Body.Close()
	if respOver.StatusCode != 429 {
		t.Fatalf("expected 429 for 5+1>5 budget, got %d", respOver.StatusCode)
	}
	if gw2.Metrics().TotalTokens != 0 {
		t.Fatalf("expected 0 tokens billed on rejected request, got %d", gw2.Metrics().TotalTokens)
	}
}

func TestS05StreamingIdempotencyReplaySSE(t *testing.T) {
	up := &MockUpstream{ChunkDelay: 15 * time.Millisecond}
	gw, err := NewGateway(Config{
		Enabled:       true,
		Listen:        "127.0.0.1:0",
		CallerToken:   "tok",
		AllowedModels: []string{"mock-stream"},
		QuotaTokens:   100,
		MaxConcurrent: 4,
	}, up)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go gw.Serve(ctx, func(a string) { ready <- a })
	addr := <-ready

	doStream := func(idem string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/completions", strings.NewReader(`{"model":"mock-stream","prompt":"stream idem","stream":true}`))
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("Idempotency-Key", idem)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("stream request failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// 1. Concurrent in-flight streaming requests with the same Idempotency-Key
	var wg sync.WaitGroup
	resps := make([]*http.Response, 2)
	bodies := make([]string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			resps[idx], bodies[idx] = doStream("stream-idem-1")
		}(i)
	}
	wg.Wait()

	for i := 0; i < 2; i++ {
		if resps[i].StatusCode != 200 {
			t.Fatalf("concurrent stream %d status=%d", i, resps[i].StatusCode)
		}
		ct := resps[i].Header.Get("Content-Type")
		if !strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("concurrent stream %d expected text/event-stream, got %q (body=%q)", i, ct, bodies[i])
		}
		if !strings.Contains(bodies[i], "data: mock-") || !strings.Contains(bodies[i], "data: done") {
			t.Fatalf("concurrent stream %d missing SSE frames: %q", i, bodies[i])
		}
	}

	// 2. Subsequent completed replay must also return valid SSE, not JSON
	rReplay, bReplay := doStream("stream-idem-1")
	if rReplay.StatusCode != 200 {
		t.Fatalf("replay status=%d", rReplay.StatusCode)
	}
	if ct := rReplay.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("replay expected Content-Type text/event-stream, got %q (body=%q)", ct, bReplay)
	}
	if !strings.Contains(bReplay, "data: mock-") || !strings.Contains(bReplay, "data: done") {
		t.Fatalf("replay missing SSE data frames: %q", bReplay)
	}
	if strings.HasPrefix(strings.TrimSpace(bReplay), "{") {
		t.Fatalf("replay returned JSON instead of SSE: %q", bReplay)
	}
	if up.Calls.Load() != 1 || gw.Metrics().Requests != 1 {
		t.Fatalf("expected 1 upstream call and 1 metered request, got calls=%d reqs=%d", up.Calls.Load(), gw.Metrics().Requests)
	}
}
