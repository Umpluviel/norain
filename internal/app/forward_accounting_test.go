package app

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestForwardAccountingModes(t *testing.T) {
	home := t.TempDir()
	write := func(at time.Time, rx string) {
		t.Helper()
		b := fmt.Sprintf(`{"instance":"x","listen":"127.0.0.1:1080","updated_at":%q,"remote_protocol":"nrp","remote_endpoint":"S1","bytes_sent":99,"bytes_received":90,"paths":{"direct":{"bytes_sent":71,"bytes_received":84},"nrp":{"connected":1,"bytes_sent":28%s}},"udp":{"enabled":true,"bytes_sent":7,"bytes_received":3}}`, at.UTC().Format(time.RFC3339Nano), rx)
		if e := os.WriteFile(filepath.Join(home, "forward-runtime.json"), []byte(b), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(time.Now(), `,"bytes_received":6`)
	for _, command := range [][]string{{"monitor", "overview", "--dry-run"}, {"monitor", "status"}, {"proxy", "status"}} {
		check := func(mode string) map[string]any {
			args := append(command, "--home", home)
			if mode != "" {
				args = append(args, "--accounting", mode)
			}
			out := run(t, "C1", 0, args...)
			if out["network_io"] != false {
				t.Fatal("unexpected probe")
			}
			return out["accounting"].(map[string]any)
		}
		for _, mode := range []string{"", "client", "both", "exit"} {
			v := check(mode)
			if mode == "" {
				mode = "both"
			}
			if v["mode"] != mode || v["note"] == "" {
				t.Fatal(v)
			}
			if mode == "exit" {
				if _, ok := v["client"]; ok {
					t.Fatal(v)
				}
			} else {
				c := v["client"].(map[string]any)
				if c["state"] != "available" || c["bytes_sent"] != float64(28) || c["bytes_received"] != float64(6) || c["udp"].(map[string]any)["bytes_sent"] != float64(7) {
					t.Fatal(c)
				}
			}
			if mode == "client" {
				if _, ok := v["exit"]; ok {
					t.Fatal(v)
				}
			} else {
				ex := v["exit"].(map[string]any)
				if ex["state"] != "unavailable" || ex["bytes_in"] != nil {
					t.Fatal(v)
				}
			}
		}
	}
	for _, args := range [][]string{{"status", "--accounting", "both"}, {"proxy", "status", "--accounting", "fake"}} {
		if _, e := Execute("C1", append(args, "--home", home)); e == nil {
			t.Fatal(args)
		}
	}
	write(time.Now().Add(-time.Minute), `,"bytes_received":6`)
	for i := 0; i < 2; i++ {
		for _, cmd := range [][]string{{"proxy", "status"}, {"monitor", "overview", "--dry-run"}} {
			v := run(t, "C1", 0, append(cmd, "--home", home)...)["accounting"].(map[string]any)
			if v["client"].(map[string]any)["state"] != "unavailable" {
				t.Fatal("incomplete or expired source", v)
			}
		}
		write(time.Now(), "")
	}
}
