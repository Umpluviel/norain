//go:build !nogui

package gui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"norain.local/norain/internal/version"
)

//go:embed index.html
var pageHTML string

type ExecFunc func(args []string) (map[string]any, error)

type Options struct {
	Listen   string
	Role     string
	Home     string
	Config   string
	Open     bool
	Executor ExecFunc
}

func randomToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func openBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "linux":
		_ = exec.Command("xdg-open", url).Start()
	}
}

// Serve runs the embedded pure-Go Web GUI on loopback only, delegating every command
// directly to the shared CLI Executor (zero duplicated authorization logic).
func Serve(ctx context.Context, opt Options, ready func(url string, token string)) error {
	if opt.Executor == nil {
		return errors.New("INVALID_ARGUMENT")
	}
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(opt.Listen)
	if err != nil {
		return errors.New("INVALID_ARGUMENT")
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("INVALID_ARGUMENT")
	}
	ln, err := net.Listen("tcp4", opt.Listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	token := randomToken()
	rendered := strings.NewReplacer(
		"__NORAIN_VERSION__", html.EscapeString(version.Current),
		"__NORAIN_TOKEN__", token,
		"__NORAIN_HOME__", html.EscapeString(opt.Home),
		"__NORAIN_CONFIG__", html.EscapeString(opt.Config),
	).Replace(pageHTML)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(rendered))
	})
	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"METHOD_NOT_ALLOWED"}`, http.StatusMethodNotAllowed)
			return
		}
		gotTok := r.Header.Get("X-Norain-Token")
		if subtle.ConstantTimeCompare([]byte(gotTok), []byte(token)) != 1 {
			http.Error(w, `{"error":"UNAUTHORIZED"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			Args []string `json:"args"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
			http.Error(w, `{"error":"INVALID_ARGUMENT"}`, http.StatusBadRequest)
			return
		}
		// Prevent recursive GUI launch from inside GUI
		if len(req.Args) > 0 && req.Args[0] == "gui" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "POLICY_DENIED"})
			return
		}
		res, execErr := opt.Executor(req.Args)
		w.Header().Set("Content-Type", "application/json")
		if execErr != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": execErr.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": res})
	})
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		gotTok := r.URL.Query().Get("token")
		if subtle.ConstantTimeCompare([]byte(gotTok), []byte(token)) != 1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}
		home := r.URL.Query().Get("home")
		view := "status"
		if r.URL.Query().Get("view") == "overview" {
			view = "overview"
		}
		sendSnap := func() {
			args := []string{"monitor", view}
			if home != "" {
				args = append(args, "--home", home)
			}
			res, _ := opt.Executor(args)
			b, _ := json.Marshal(map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "monitor": res})
			_, _ = w.Write([]byte("data: " + string(b) + "\n\n"))
			flusher.Flush()
		}
		sendSnap()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				sendSnap()
			}
		}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	url := "http://" + ln.Addr().String() + "/"
	if ready != nil {
		ready(url, token)
	}
	if opt.Open {
		openBrowser(url)
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
