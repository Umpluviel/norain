//go:build !nogui

package gui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"norain.local/norain/internal/version"
)

func TestGUIServeAndSharedExecutor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan [2]string, 1)
	go Serve(ctx, Options{
		Listen: "127.0.0.1:0",
		Role:   "C1",
		Open:   false,
		Executor: func(args []string) (map[string]any, error) {
			return map[string]any{"echo": args}, nil
		},
	}, func(url, tok string) { ready <- [2]string{url, tok} })
	info := <-ready
	baseURL, tok := info[0], info[1]

	// HTML index renders
	resp, err := http.Get(baseURL)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET / failed: %v", err)
	}
	html, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(html), "<title>"+version.Product) {
		t.Fatal("missing GUI title")
	}

	// Unauthorized API call rejected
	rUnauth, err := http.Post(baseURL+"api/exec", "application/json", strings.NewReader(`{"args":["version"]}`))
	if err != nil || rUnauth.StatusCode != 401 {
		t.Fatalf("expected 401 without token, got %v %v", rUnauth, err)
	}
	rUnauth.Body.Close()

	// Authorized API call delegates to Executor
	req, _ := http.NewRequest(http.MethodPost, baseURL+"api/exec", strings.NewReader(`{"args":["config","schema"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Norain-Token", tok)
	rOK, err := http.DefaultClient.Do(req)
	if err != nil || rOK.StatusCode != 200 {
		t.Fatalf("authorized /api/exec failed: %v %v", rOK, err)
	}
	var out map[string]any
	_ = json.NewDecoder(rOK.Body).Decode(&out)
	rOK.Body.Close()
	if out["ok"] != true {
		t.Fatalf("unexpected /api/exec output: %+v", out)
	}
}
