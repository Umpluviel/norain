package token

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Request struct {
	Model          string `json:"model"`
	Prompt         string `json:"prompt"`
	Stream         bool   `json:"stream"`
	MaxTokens      int    `json:"max_tokens,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

type Response struct {
	ID               string  `json:"id"`
	Model            string  `json:"model"`
	Content          string  `json:"content"`
	PromptTokens     int     `json:"prompt_tokens"`
	CompletionTokens int     `json:"completion_tokens"`
	TotalTokens      int     `json:"total_tokens"`
	CostUSD          float64 `json:"cost_usd"`
	Replayed         bool    `json:"replayed,omitempty"`
}

type Upstream interface {
	Complete(ctx context.Context, req Request) (Response, error)
	Stream(ctx context.Context, req Request, onChunk func(chunk string) error) (Response, error)
}

type MockUpstream struct {
	FailModel  string
	ChunkDelay time.Duration
	Calls      atomic.Int64
}

func estimatePromptTokens(prompt string) int {
	return max(1, len(strings.Fields(prompt)))
}

func (m *MockUpstream) Complete(ctx context.Context, req Request) (Response, error) {
	if req.Model == m.FailModel && m.FailModel != "" {
		return Response{}, errors.New("UPSTREAM_FAILED")
	}
	select {
	case <-ctx.Done():
		return Response{}, ctx.Err()
	default:
	}
	n := m.Calls.Add(1)
	pTok := estimatePromptTokens(req.Prompt)
	cTok := 4
	if req.MaxTokens > 0 && cTok > req.MaxTokens {
		cTok = req.MaxTokens
	}
	return Response{
		ID:               fmt.Sprintf("mock-%d", n),
		Model:            req.Model,
		Content:          "mock-ok",
		PromptTokens:     pTok,
		CompletionTokens: cTok,
		TotalTokens:      pTok + cTok,
		CostUSD:          float64(pTok+cTok) * 0.00001,
	}, nil
}

func (m *MockUpstream) Stream(ctx context.Context, req Request, onChunk func(chunk string) error) (Response, error) {
	if req.Model == m.FailModel && m.FailModel != "" {
		return Response{}, errors.New("UPSTREAM_FAILED")
	}
	n := m.Calls.Add(1)
	chunks := []string{"mock-", "stream-", "chunk-", "done"}
	if req.MaxTokens > 0 && len(chunks) > req.MaxTokens {
		chunks = chunks[:req.MaxTokens]
	}
	for _, ch := range chunks {
		if m.ChunkDelay > 0 {
			select {
			case <-ctx.Done():
				return Response{}, ctx.Err()
			case <-time.After(m.ChunkDelay):
			}
		}
		if err := onChunk(ch); err != nil {
			return Response{}, err
		}
	}
	pTok := estimatePromptTokens(req.Prompt)
	cTok := len(chunks)
	return Response{
		ID:               fmt.Sprintf("mock-s-%d", n),
		Model:            req.Model,
		Content:          strings.Join(chunks, ""),
		PromptTokens:     pTok,
		CompletionTokens: cTok,
		TotalTokens:      pTok + cTok,
		CostUSD:          float64(pTok+cTok) * 0.00001,
	}, nil
}

type Config struct {
	Enabled       bool
	Listen        string
	CallerToken   string
	UpstreamKey   string // NEVER exposed to callers or logs
	AllowedModels []string
	AllowedScopes []string
	QuotaTokens   int64
	MaxConcurrent int
}

type Metering struct {
	Enabled          bool    `json:"enabled"`
	Listen           string  `json:"listen"`
	Requests         uint64  `json:"requests"`
	PromptTokens     uint64  `json:"prompt_tokens"`
	CompletionTokens uint64  `json:"completion_tokens"`
	TotalTokens      uint64  `json:"total_tokens"`
	CostUSD          float64 `json:"cost_usd"`
	Active           int64   `json:"active"`
	Rejected         uint64  `json:"rejected"`
	Cancelled        uint64  `json:"cancelled"`
}

type idemEntry struct {
	done     chan struct{}
	inFlight bool
	stream   bool
	chunks   []string
	resp     Response
	err      error
}

type Gateway struct {
	cfg      Config
	upstream Upstream
	slots    chan struct{}
	mu       sync.Mutex
	idem     map[string]*idemEntry
	used     int64
	reserved int64
	reqs     uint64
	pTok     uint64
	cTok     uint64
	active   atomic.Int64
	rejected atomic.Uint64
	cancel   atomic.Uint64
	listen   atomic.Value
}

func NewGateway(cfg Config, up Upstream) (*Gateway, error) {
	if up == nil {
		up = &MockUpstream{}
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 8
	}
	if cfg.QuotaTokens <= 0 {
		cfg.QuotaTokens = 10000
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if len(cfg.AllowedModels) == 0 {
		cfg.AllowedModels = []string{"mock-small", "mock-stream"}
	}
	if len(cfg.AllowedScopes) == 0 {
		cfg.AllowedScopes = []string{"completions:read", "completions:stream"}
	}
	g := &Gateway{
		cfg:      cfg,
		upstream: up,
		slots:    make(chan struct{}, cfg.MaxConcurrent),
		idem:     map[string]*idemEntry{},
	}
	g.listen.Store(cfg.Listen)
	return g, nil
}

func (g *Gateway) Metrics() Metering {
	addr, _ := g.listen.Load().(string)
	g.mu.Lock()
	defer g.mu.Unlock()
	tot := g.pTok + g.cTok
	return Metering{
		Enabled:          g.cfg.Enabled,
		Listen:           addr,
		Requests:         g.reqs,
		PromptTokens:     g.pTok,
		CompletionTokens: g.cTok,
		TotalTokens:      tot,
		CostUSD:          float64(tot) * 0.00001,
		Active:           g.active.Load(),
		Rejected:         g.rejected.Load(),
		Cancelled:        g.cancel.Load(),
	}
}

// Serve listens ONLY when cfg.Enabled == true (G16: disabled means zero listeners).
func (g *Gateway) Serve(ctx context.Context, ready func(string)) error {
	if !g.cfg.Enabled {
		return errors.New("DISABLED")
	}
	ln, err := net.Listen("tcp4", g.cfg.Listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	addr := ln.Addr().String()
	g.listen.Store(addr)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/completions", g.handleComplete)
	mux.HandleFunc("/v1/usage", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(g.Metrics())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if ready != nil {
		ready(addr)
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (g *Gateway) handleComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		g.rejected.Add(1)
		http.Error(w, `{"error":"METHOD_NOT_ALLOWED"}`, http.StatusMethodNotAllowed)
		return
	}
	if g.cfg.CallerToken != "" {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(auth), []byte(g.cfg.CallerToken)) != 1 {
			g.rejected.Add(1)
			http.Error(w, `{"error":"UNAUTHORIZED"}`, http.StatusUnauthorized)
			return
		}
	}
	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
		g.rejected.Add(1)
		http.Error(w, `{"error":"INVALID_ARGUMENT"}`, http.StatusBadRequest)
		return
	}
	if !slices.Contains(g.cfg.AllowedModels, req.Model) {
		g.rejected.Add(1)
		http.Error(w, `{"error":"MODEL_NOT_ALLOWED"}`, http.StatusForbidden)
		return
	}
	scope := r.Header.Get("X-Norain-Scope")
	if scope != "" && !slices.Contains(g.cfg.AllowedScopes, scope) {
		g.rejected.Add(1)
		http.Error(w, `{"error":"SCOPE_DENIED"}`, http.StatusForbidden)
		return
	}
	idemKey := r.Header.Get("Idempotency-Key")
	if idemKey == "" {
		idemKey = req.IdempotencyKey
	}
	var ownedIdem *idemEntry
	if idemKey != "" {
		g.mu.Lock()
		if existing, ok := g.idem[idemKey]; ok {
			if !existing.inFlight {
				cached := existing.resp
				isStream := req.Stream || existing.stream
				chunks := slices.Clone(existing.chunks)
				g.mu.Unlock()
				if isStream {
					writeSSEReplay(w, chunks, cached.Content)
					return
				}
				cached.Replayed = true
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(cached)
				return
			}
			doneCh := existing.done
			g.mu.Unlock()
			select {
			case <-doneCh:
				g.mu.Lock()
				resp := existing.resp
				err := existing.err
				isStream := req.Stream || existing.stream
				chunks := slices.Clone(existing.chunks)
				g.mu.Unlock()
				if err != nil {
					g.rejected.Add(1)
					writeGatewayError(w, err, false)
					return
				}
				if isStream {
					writeSSEReplay(w, chunks, resp.Content)
					return
				}
				resp.Replayed = true
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(resp)
				return
			case <-r.Context().Done():
				g.cancel.Add(1)
				return
			}
		}
		ownedIdem = &idemEntry{done: make(chan struct{}), inFlight: true, stream: req.Stream}
		g.idem[idemKey] = ownedIdem
		g.mu.Unlock()
	}

	idemSettled := false
	finishIdem := func(resp Response, chunks []string, err error) {
		if ownedIdem == nil || idemSettled {
			return
		}
		idemSettled = true
		g.mu.Lock()
		ownedIdem.inFlight = false
		if err != nil {
			ownedIdem.err = err
			if g.idem[idemKey] == ownedIdem {
				delete(g.idem, idemKey)
			}
		} else {
			ownedIdem.resp = resp
			ownedIdem.chunks = slices.Clone(chunks)
		}
		close(ownedIdem.done)
		g.mu.Unlock()
	}
	defer func() {
		if !idemSettled {
			finishIdem(Response{}, nil, errors.New("ABORTED"))
		}
	}()

	// The mock budget covers the estimated prompt and one token per output
	// chunk. This local meter cannot enforce a remote provider's billing.
	pTokEst := estimatePromptTokens(req.Prompt)
	cTokEst := req.MaxTokens
	if cTokEst <= 0 {
		cTokEst = 4
	}
	reserve := g.reserveQuota(pTokEst, cTokEst)
	if reserve == 0 {
		g.rejected.Add(1)
		finishIdem(Response{}, nil, errQuotaExceeded)
		writeGatewayError(w, errQuotaExceeded, false)
		return
	}

	var chunks []string
	settle := func(resp *Response) error {
		if reserve == 0 {
			return nil
		}
		err := g.settleQuota(reserve, resp, pTokEst, len(chunks))
		reserve = 0
		return err
	}
	defer settle(nil)

	select {
	case g.slots <- struct{}{}:
		g.active.Add(1)
		defer func() {
			g.active.Add(-1)
			<-g.slots
		}()
	default:
		g.rejected.Add(1)
		_ = settle(nil)
		finishIdem(Response{}, nil, errConcurrencyLimit)
		writeGatewayError(w, errConcurrencyLimit, false)
		return
	}

	var resp Response
	var err error
	streamStarted := false
	if req.Stream {
		flusher, _ := w.(http.Flusher)
		var sendErr error
		resp, err = g.upstream.Stream(r.Context(), req, func(chunk string) error {
			if sendErr != nil {
				return sendErr
			}
			if sendErr = r.Context().Err(); sendErr != nil {
				return sendErr
			}
			if len(chunks) >= cTokEst {
				sendErr = errQuotaExceeded
				return sendErr
			}
			if !streamStarted {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				// Even a failed first Write can commit the HTTP status.
				streamStarted = true
			}
			if _, sendErr = fmt.Fprintf(w, "data: %s\n\n", chunk); sendErr != nil {
				return sendErr
			}
			chunks = append(chunks, chunk)
			if flusher != nil {
				flusher.Flush()
			}
			return nil
		})
		if sendErr != nil {
			err = sendErr
		}
	} else {
		resp, err = g.upstream.Complete(r.Context(), req)
	}

	if err == nil {
		err = settle(&resp)
	} else {
		_ = settle(nil)
	}
	if err != nil {
		finishIdem(Response{}, nil, err)
		if r.Context().Err() != nil {
			g.cancel.Add(1)
			return
		}
		g.rejected.Add(1)
		writeGatewayError(w, err, streamStarted)
		return
	}
	finishIdem(resp, chunks, nil)
	if req.Stream {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

var (
	errQuotaExceeded    = errors.New("QUOTA_EXCEEDED")
	errConcurrencyLimit = errors.New("CONCURRENCY_LIMIT")
)

// Only local error codes may be sent to clients. Once an SSE frame has been
// written, the HTTP status is fixed and the error must travel in the stream.
func writeGatewayError(w http.ResponseWriter, err error, streaming bool) {
	status, code := http.StatusBadGateway, "UPSTREAM_FAILED"
	switch {
	case errors.Is(err, errQuotaExceeded):
		status, code = http.StatusTooManyRequests, "QUOTA_EXCEEDED"
	case errors.Is(err, errConcurrencyLimit):
		status, code = http.StatusTooManyRequests, "CONCURRENCY_LIMIT"
	}
	if streaming {
		fmt.Fprintf(w, "event: error\ndata: {\"error\":\"%s\"}\n\n", code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func writeSSEReplay(w http.ResponseWriter, chunks []string, content string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Norain-Replayed", "true")
	flusher, _ := w.(http.Flusher)
	if len(chunks) == 0 && content != "" {
		chunks = []string{content}
	}
	for _, ch := range chunks {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", ch)
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func (g *Gateway) reserveQuota(prompt, completion int) int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	available := g.cfg.QuotaTokens - g.used - g.reserved
	// Compare before adding: max_tokens may be as large as MaxInt.
	if int64(prompt) > available || int64(completion) > available-int64(prompt) {
		return 0
	}
	reserve := int64(prompt) + int64(completion)
	g.reserved += reserve
	return reserve
}

// Release, validate and record in one critical section. On an interrupted
// mock stream the delivered prefix is still billable, even without a final
// usage report. The writer bounds sent by the reserved completion count.
func (g *Gateway) settleQuota(reserve int64, resp *Response, prompt, sent int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reserved -= reserve
	var err error
	if resp != nil {
		switch {
		case resp.PromptTokens < 0 || resp.CompletionTokens < 0 || resp.PromptTokens > resp.TotalTokens ||
			resp.CompletionTokens != resp.TotalTokens-resp.PromptTokens:
			err = errors.New("INVALID_USAGE")
		case int64(resp.TotalTokens) > g.cfg.QuotaTokens-g.used-g.reserved:
			err = errQuotaExceeded
		default:
			prompt, sent = resp.PromptTokens, resp.CompletionTokens
		}
	}
	if (resp == nil || err != nil) && sent == 0 {
		return err
	}
	g.used += int64(prompt) + int64(sent)
	g.reqs++
	g.pTok += uint64(prompt)
	g.cTok += uint64(sent)
	return err
}
