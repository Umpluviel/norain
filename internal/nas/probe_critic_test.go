package nas

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestProbeNASStagingBackslashBypassAndUnassignedChunks(t *testing.T) {
	root, base := startTestNAS(t, Options{QuotaBytes: 8192})

	doReq := func(method, urlPath string, body []byte) (*http.Response, string) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, base+urlPath, r)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		if body != nil {
			req.ContentLength = int64(len(body))
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// Probe 1: Windows backslash traversal into .norain-staging via GET / PUT / DELETE / chunk?path=
	if runtime.GOOS == "windows" {
		stagingDir := filepath.Join(root, ".norain-staging")
		if err := os.MkdirAll(stagingDir, 0700); err != nil {
			t.Fatal(err)
		}
		secretPart := filepath.Join(stagingDir, "secret.part")
		if err := os.WriteFile(secretPart, []byte("secret-staging-bytes"), 0600); err != nil {
			t.Fatal(err)
		}

		// Try GET /.norain-staging%5Csecret.part
		resp, body := doReq(http.MethodGet, "/.norain-staging%5Csecret.part", nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("BUG REPRODUCED: GET /.norain-staging%%5Csecret.part bypassed isStagingPath: status=%d body=%q", resp.StatusCode, body)
		}

		// Try POST /_norain/chunk?path=.norain-staging%5Cinjected.txt
		data := []byte("injected")
		sum := sha256.Sum256(data)
		resp, body = doReq(http.MethodPost, fmt.Sprintf("/_norain/chunk?path=.norain-staging%%5Cinjected.txt&offset=0&final=1&total_size=%d&sha256=%s", len(data), hex.EncodeToString(sum[:])), data)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("BUG REPRODUCED: chunk?path=.norain-staging%%5Cinjected.txt bypassed isStagingPath: status=%d body=%q", resp.StatusCode, body)
		}
	}

	// Probe 2: Legacy chunk upload WITHOUT task_id preserves pre-existing <target>.norain.part
	// and never reuses stale unfinalized staging on fresh offset=0.
	userPart := filepath.Join(root, "legacy.bin.norain.part")
	if err := os.WriteFile(userPart, []byte("user-legacy-part-intact"), 0600); err != nil {
		t.Fatal(err)
	}
	// Abandon an unassigned chunk 1 at offset=0
	resp, body := doReq(http.MethodPost, "/_norain/chunk?path=legacy.bin&offset=0", []byte("STALE-PART-1-"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stale chunk 1 failed: %d %s", resp.StatusCode, body)
	}
	// Start fresh unassigned upload at offset=0 with different content, then final chunk at offset=5
	p1 := []byte("FRESH")
	p2 := []byte("-DATA")
	full := append(append([]byte(nil), p1...), p2...)
	sum := sha256.Sum256(full)
	resp, body = doReq(http.MethodPost, "/_norain/chunk?path=legacy.bin&offset=0", p1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fresh chunk 1 failed: %d %s", resp.StatusCode, body)
	}
	resp, body = doReq(http.MethodPost, fmt.Sprintf("/_norain/chunk?path=legacy.bin&offset=%d&final=1&total_size=%d&sha256=%s", len(p1), len(full), hex.EncodeToString(sum[:])), p2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fresh final chunk failed: %d %s", resp.StatusCode, body)
	}
	got, err := os.ReadFile(filepath.Join(root, "legacy.bin"))
	if err != nil || !bytes.Equal(got, full) {
		t.Fatalf("legacy.bin mismatch: got=%q want=%q err=%v", string(got), string(full), err)
	}
	gotPart, _ := os.ReadFile(userPart)
	if string(gotPart) != "user-legacy-part-intact" {
		t.Fatalf("legacy.bin.norain.part was modified: %q", string(gotPart))
	}
}
