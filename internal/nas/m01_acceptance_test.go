package nas

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestM01NASChunkUploadProtectsPreExistingPartFileAndCleansUp(t *testing.T) {
	root, base := startTestNAS(t, Options{QuotaBytes: 4096})

	preserved := map[string][]byte{
		filepath.Join(root, "doc.bin.norain.part"):  []byte("precious-user-part-doc"),
		filepath.Join(root, "race.bin.norain.part"): []byte("precious-user-part-race"),
		filepath.Join(root, "unrelated.txt"):        []byte("unrelated-nas-file"),
	}
	for p, b := range preserved {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	assertPreserved := func() {
		t.Helper()
		for p, want := range preserved {
			got, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("preserved file %s changed: got=%q want=%q err=%v", p, string(got), string(want), err)
			}
		}
	}
	assertStagingEmpty := func() {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(root, ".norain-staging"))
		if os.IsNotExist(err) {
			return
		}
		if err != nil {
			t.Fatalf("read .norain-staging: %v", err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".part") || strings.HasSuffix(e.Name(), ".meta.json") {
				t.Fatalf("unexpected staging artifact remaining: %s", e.Name())
			}
		}
	}

	doChunk := func(query string, data []byte) (*http.Response, string) {
		req, err := http.NewRequest(http.MethodPost, base+"/_norain/chunk?"+query, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		req.ContentLength = int64(len(data))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// 1. Direct access to /.norain-staging must be forbidden.
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		req, _ := http.NewRequest(method, base+"/.norain-staging/secret.part", strings.NewReader("x"))
		req.SetBasicAuth("admin", "secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s /.norain-staging expected 403, got %d", method, resp.StatusCode)
		}
	}

	// 2. Failed chunk commit (wrong sha256) cleans up its own staging files without touching doc.bin.norain.part.
	p1 := []byte("chunk-one-")
	p2 := []byte("chunk-two")
	full := append(append([]byte(nil), p1...), p2...)
	sum := sha256.Sum256(full)
	shaHex := hex.EncodeToString(sum[:])

	resp, body := doChunk("path=doc.bin&task_id=nas-bad&offset=0", p1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chunk 1 failed: %d %s", resp.StatusCode, body)
	}
	resp, body = doChunk(fmt.Sprintf("path=doc.bin&task_id=nas-bad&offset=%d&final=1&total_size=%d&sha256=%s", len(p1), len(full), strings.Repeat("0", 64)), p2)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on sha256 mismatch, got %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(root, "doc.bin")); !os.IsNotExist(err) {
		t.Fatal("failed chunk upload committed doc.bin")
	}
	assertPreserved()
	assertStagingEmpty()

	// 3. Valid multi-chunk upload + explicit overwrite=1 upload both clean up .norain-staging metadata.
	resp, body = doChunk("path=doc.bin&task_id=nas-ok&offset=0", p1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid chunk 1 failed: %d %s", resp.StatusCode, body)
	}
	resp, body = doChunk(fmt.Sprintf("path=doc.bin&task_id=nas-ok&offset=%d&final=1&total_size=%d&sha256=%s", len(p1), len(full), shaHex), p2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid final chunk failed: %d %s", resp.StatusCode, body)
	}
	got, err := os.ReadFile(filepath.Join(root, "doc.bin"))
	if err != nil || !bytes.Equal(got, full) {
		t.Fatalf("doc.bin mismatch: got=%q want=%q err=%v", string(got), string(full), err)
	}
	assertPreserved()
	assertStagingEmpty()

	// Overwrite=1 replacement also removes .meta.json in .norain-staging.
	v2 := []byte("updated-nas-doc-payload")
	v2Sum := sha256.Sum256(v2)
	resp, body = doChunk(fmt.Sprintf("path=doc.bin&task_id=nas-ow&offset=0&final=1&overwrite=1&total_size=%d&sha256=%s", len(v2), hex.EncodeToString(v2Sum[:])), v2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overwrite=1 commit failed: %d %s", resp.StatusCode, body)
	}
	assertPreserved()
	assertStagingEmpty()

	// 4. Concurrent final commits targeting race.bin: only one wins, staging clean, race.bin.norain.part intact.
	const workers = 6
	var wg sync.WaitGroup
	codes := make(chan int, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			data := bytes.Repeat([]byte{byte('A' + idx)}, 64)
			s := sha256.Sum256(data)
			r, _ := doChunk(fmt.Sprintf("path=race.bin&task_id=nas-race-%d&offset=0&final=1&total_size=%d&sha256=%s", idx, len(data), hex.EncodeToString(s[:])), data)
			codes <- r.StatusCode
		}(i)
	}
	close(start)
	wg.Wait()
	close(codes)
	wins, conflicts := 0, 0
	for c := range codes {
		switch c {
		case http.StatusOK:
			wins++
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("unexpected concurrent NAS chunk status %d", c)
		}
	}
	if wins != 1 || conflicts != workers-1 {
		t.Fatalf("expected 1 win and %d conflicts, got wins=%d conflicts=%d", workers-1, wins, conflicts)
	}
	assertPreserved()
	assertStagingEmpty()
}

func TestM01NASSoftDeleteMetadataAtomicity(t *testing.T) {
	root, base := startTestNAS(t, Options{})

	if err := os.MkdirAll(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "dir1", "inner"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "item.txt"), []byte("item-data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dir1", "inner", "nested.txt"), []byte("nested-data"), 0600); err != nil {
		t.Fatal(err)
	}
	victimPath := filepath.Join(root, "victim.txt")
	if err := os.WriteFile(victimPath, []byte("must-not-lose-original"), 0600); err != nil {
		t.Fatal(err)
	}

	doDelete := func(urlPath string) int {
		req, err := http.NewRequest(http.MethodDelete, base+urlPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Successful deletes produce trash entries each paired with valid .meta/<entry>.json.
	if code := doDelete("/sub/item.txt"); code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting /sub/item.txt, got %d", code)
	}
	if code := doDelete("/dir1"); code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting /dir1, got %d", code)
	}

	trashDir := filepath.Join(root, ".norain-trash")
	entries, err := os.ReadDir(trashDir)
	if err != nil {
		t.Fatal(err)
	}
	gotOrig := map[string]bool{}
	itemCount := 0
	for _, e := range entries {
		if e.Name() == ".meta" {
			continue
		}
		itemCount++
		metaBytes, err := os.ReadFile(filepath.Join(trashDir, ".meta", e.Name()+".json"))
		if err != nil {
			t.Fatalf("missing .meta for trash entry %s: %v", e.Name(), err)
		}
		var meta trashMeta
		if err := json.Unmarshal(metaBytes, &meta); err != nil {
			t.Fatalf("invalid metadata JSON for %s: %v", e.Name(), err)
		}
		if meta.OriginalPath == "" || meta.TrashName != e.Name() {
			t.Fatalf("incomplete trash metadata: %+v", meta)
		}
		gotOrig[meta.OriginalPath] = true
	}
	if itemCount != 2 || !gotOrig["sub/item.txt"] || !gotOrig["dir1"] {
		t.Fatalf("expected trash metadata for sub/item.txt and dir1, got count=%d orig=%v", itemCount, gotOrig)
	}

	// 2. Simulate metadata directory/write failure: replace .norain-trash/.meta with a regular file.
	metaDir := filepath.Join(trashDir, ".meta")
	if err := os.RemoveAll(metaDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaDir, []byte("blocker"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := doDelete("/victim.txt"); code == http.StatusNoContent {
		t.Fatalf("soft-delete must NOT return 204 when metadata creation/write fails")
	}
	// Original file MUST remain intact at its original path!
	gotVictim, err := os.ReadFile(victimPath)
	if err != nil || string(gotVictim) != "must-not-lose-original" {
		t.Fatalf("original file lost or modified after metadata write failure: got=%q err=%v", string(gotVictim), err)
	}
}
