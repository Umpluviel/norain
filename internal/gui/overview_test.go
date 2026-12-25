//go:build !nogui

package gui

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOverviewStreamPreservesLegacy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ready := make(chan [2]string, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, Options{Executor: func(args []string) (map[string]any, error) { return map[string]any{"args": args}, nil }}, func(base, token string) { ready <- [2]string{base, token} })
	}()
	var info [2]string
	select {
	case info = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	home := t.TempDir()
	client := http.Client{Timeout: 5 * time.Second}
	for _, tc := range []struct{ view, command string }{{"", "status"}, {"overview", "overview"}, {"other", "status"}} {
		q := url.Values{"view": {tc.view}, "token": {info[1]}, "home": {home}}
		r, err := client.Get(info[0] + "api/events?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(r.Body).ReadString('\n')
		r.Body.Close()
		var data struct{ Monitor struct{ Args []string } }
		if r.StatusCode != 200 || err != nil || !strings.HasPrefix(line, "data: ") || json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &data) != nil || !slices.Equal(data.Monitor.Args, []string{"monitor", tc.command, "--home", home}) {
			t.Fatalf("unexpected event %s: %v", line, err)
		}
	}
	resp, err := client.Get(info[0] + "api/events?view=overview")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
