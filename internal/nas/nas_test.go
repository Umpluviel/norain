package nas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/transfer"
)

type unknownLenReader struct {
	r io.Reader
}

func (u unknownLenReader) Read(p []byte) (int, error) {
	return u.r.Read(p)
}

func TestT08NASChunkUploadSafetyAndIntegrity(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go Serve(ctx, Options{
		RootDir:  root,
		Listen:   "127.0.0.1:0",
		Username: "admin",
		Password: "secret",
	}, func(addr string) { ready <- addr })
	addr := <-ready
	base := "http://" + addr

	doChunk := func(query string, body io.Reader, contentLen int64) (*http.Response, string) {
		req, err := http.NewRequest(http.MethodPost, base+"/_norain/chunk?"+query, body)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		req.ContentLength = contentLen
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// T08a: Chunk > 16 MiB with known Content-Length MUST be rejected with 413 (never silently truncated).
	oversize := make([]byte, (16<<20)+1024)
	resp, body := doChunk("path=oversize-known.bin&offset=0&final=1&sha256=0000000000000000000000000000000000000000000000000000000000000000", bytes.NewReader(oversize), int64(len(oversize)))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversize known-length chunk, got %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(root, "oversize-known.bin")); !os.IsNotExist(err) {
		t.Fatal("oversize known-length upload committed final file")
	}

	// T08b: Chunk > 16 MiB with UNKNOWN Content-Length (-1, chunked) MUST ALSO be rejected with 413!
	resp, body = doChunk("path=oversize-chunked.bin&offset=0&final=1&sha256=0000000000000000000000000000000000000000000000000000000000000000", unknownLenReader{r: bytes.NewReader(oversize)}, -1)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversize unknown-length chunk, got %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(root, "oversize-chunked.bin")); !os.IsNotExist(err) {
		t.Fatal("oversize unknown-length upload committed final file")
	}

	// T08c: Final commit without SHA-256 MUST be rejected with 400.
	resp, body = doChunk("path=nosha.bin&offset=0&final=1", bytes.NewReader([]byte("hello")), 5)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when sha256 omitted on final=1, got %d %s", resp.StatusCode, body)
	}

	// T08d: Multi-chunk upload with wrong total_size MUST be rejected with 409 and NOT commit final file.
	part1 := []byte("hello-")
	part2 := []byte("norain-nas")
	full := append(append([]byte(nil), part1...), part2...)
	sum := sha256.Sum256(full)
	shaHex := hex.EncodeToString(sum[:])

	resp, _ = doChunk("path=badlen.bin&offset=0", bytes.NewReader(part1), int64(len(part1)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chunk 1 failed: %d", resp.StatusCode)
	}
	resp, body = doChunk(fmt.Sprintf("path=badlen.bin&offset=%d&final=1&total_size=999&sha256=%s", len(part1), shaHex), bytes.NewReader(part2), int64(len(part2)))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on total_size mismatch, got %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(root, "badlen.bin")); !os.IsNotExist(err) {
		t.Fatal("total_size mismatch committed final file")
	}

	// T08e: Valid multi-chunk upload commits cleanly, and duplicate commit without overwrite=1 returns 409 TARGET_EXISTS!
	resp, _ = doChunk("path=good.bin&offset=0", bytes.NewReader(part1), int64(len(part1)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid chunk 1 failed: %d", resp.StatusCode)
	}
	resp, body = doChunk(fmt.Sprintf("path=good.bin&offset=%d&final=1&total_size=%d&sha256=%s", len(part1), len(full), shaHex), bytes.NewReader(part2), int64(len(part2)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid final chunk failed: %d %s", resp.StatusCode, body)
	}
	got, err := os.ReadFile(filepath.Join(root, "good.bin"))
	if err != nil || !bytes.Equal(got, full) {
		t.Fatalf("committed file mismatch: got=%q want=%q err=%v", string(got), string(full), err)
	}
	// Duplicate commit without overwrite=1 MUST fail with 409 and preserve original!
	other := []byte("DIFFERENT")
	oSum := sha256.Sum256(other)
	resp, body = doChunk(fmt.Sprintf("path=good.bin&offset=0&final=1&total_size=%d&sha256=%s", len(other), hex.EncodeToString(oSum[:])), bytes.NewReader(other), int64(len(other)))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 TARGET_EXISTS on duplicate commit, got %d %s", resp.StatusCode, body)
	}
	got2, _ := os.ReadFile(filepath.Join(root, "good.bin"))
	if !bytes.Equal(got2, full) {
		t.Fatal("existing NAS file was overwritten")
	}
}

func startTestNAS(t *testing.T, opt Options) (string, string) {
	t.Helper()
	root := t.TempDir()
	opt.RootDir = root
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	if opt.Username == "" {
		opt.Username = "admin"
		opt.Password = "secret"
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ready := make(chan string, 1)
	go Serve(ctx, opt, func(addr string) { ready <- addr })
	addr := <-ready
	return root, "http://" + addr
}

func TestB02TrashCollisionAndMetadata(t *testing.T) {
	root, base := startTestNAS(t, Options{})

	if err := os.MkdirAll(filepath.Join(root, "a"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "b"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "doc"), []byte("from-a"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b", "doc"), []byte("from-b"), 0600); err != nil {
		t.Fatal(err)
	}

	doDelete := func(p string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodDelete, base+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE %s: expected 204, got %d", p, resp.StatusCode)
		}
	}

	// Delete /a/doc and /b/doc back-to-back (same second).
	doDelete("/a/doc")
	doDelete("/b/doc")

	trashDir := filepath.Join(root, ".norain-trash")
	entries, err := os.ReadDir(trashDir)
	if err != nil {
		t.Fatal(err)
	}
	var trashFiles []string
	contents := map[string]bool{}
	origPaths := map[string]bool{}
	for _, e := range entries {
		if e.Name() == ".meta" {
			continue
		}
		trashFiles = append(trashFiles, e.Name())
		b, err := os.ReadFile(filepath.Join(trashDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		contents[string(b)] = true

		metaBytes, err := os.ReadFile(filepath.Join(trashDir, ".meta", e.Name()+".json"))
		if err != nil {
			t.Fatalf("missing trash metadata for %s: %v", e.Name(), err)
		}
		var meta trashMeta
		if err := json.Unmarshal(metaBytes, &meta); err != nil {
			t.Fatalf("invalid trash metadata JSON: %v", err)
		}
		origPaths[meta.OriginalPath] = true
	}
	if len(trashFiles) != 2 {
		t.Fatalf("expected 2 trash entries, got %d (%v)", len(trashFiles), trashFiles)
	}
	if !contents["from-a"] || !contents["from-b"] {
		t.Fatalf("expected both file contents in trash, got %v", contents)
	}
	if !origPaths["a/doc"] || !origPaths["b/doc"] {
		t.Fatalf("expected original relative paths a/doc and b/doc in metadata, got %v", origPaths)
	}

	// Verify moveNoReplace refuses to overwrite an existing trash entry.
	existingTrash := filepath.Join(trashDir, trashFiles[0])
	otherSrc := filepath.Join(root, "other.txt")
	if err := os.WriteFile(otherSrc, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := moveNoReplace(otherSrc, existingTrash, false); !errors.Is(err, transfer.ErrTargetExists) {
		t.Fatalf("expected ErrTargetExists on trash collision, got %v", err)
	}
}

func TestB02BrowserUploadNoOverwriteAndExplicitOverwrite(t *testing.T) {
	root, base := startTestNAS(t, Options{})

	target := filepath.Join(root, "report.txt")
	if err := os.WriteFile(target, []byte("v1"), 0600); err != nil {
		t.Fatal(err)
	}

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	postUpload := func(urlPath, filename, content, formOverwrite string) (*http.Response, string) {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		if formOverwrite != "" {
			if err := mw.WriteField("overwrite", formOverwrite); err != nil {
				t.Fatal(err)
			}
		}
		fw, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, base+urlPath, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := noRedirectClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// Default browser upload to existing filename MUST fail with 409 DEST_EXISTS and preserve v1.
	resp, body := postUpload("/", "report.txt", "v2", "")
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "DEST_EXISTS") {
		t.Fatalf("expected 409 DEST_EXISTS, got %d %q", resp.StatusCode, body)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "v1" {
		t.Fatalf("existing file overwritten: got %q want %q", string(got), "v1")
	}

	// Explicit overwrite via query param overwrite=1 succeeds.
	resp, body = postUpload("/?overwrite=1", "report.txt", "v2", "")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on overwrite=1, got %d %q", resp.StatusCode, body)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "v2" {
		t.Fatalf("expected v2 after query overwrite, got %q", string(got))
	}

	// Explicit overwrite via form field overwrite=true succeeds.
	resp, body = postUpload("/", "report.txt", "v3", "true")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on form overwrite=true, got %d %q", resp.StatusCode, body)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "v3" {
		t.Fatalf("expected v3 after form overwrite, got %q", string(got))
	}

	// WebDAV PUT replace semantics remain intact.
	putReq, err := http.NewRequest(http.MethodPut, base+"/report.txt", strings.NewReader("v4"))
	if err != nil {
		t.Fatal(err)
	}
	putReq.SetBasicAuth("admin", "secret")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on WebDAV PUT replace, got %d", putResp.StatusCode)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "v4" {
		t.Fatalf("expected v4 after WebDAV PUT, got %q", string(got))
	}
}

func TestB02UnknownLengthPutQuotaAndChunkProgressPreservation(t *testing.T) {
	// Part 1: Unknown-length PUT quota enforcement without exceeding quota or corrupting existing files.
	root, base := startTestNAS(t, Options{QuotaBytes: 100})

	doPut := func(p string, data []byte, contentLen int64) (*http.Response, string) {
		t.Helper()
		var body io.Reader = bytes.NewReader(data)
		if contentLen < 0 {
			body = unknownLenReader{r: body}
		}
		req, err := http.NewRequest(http.MethodPut, base+p, body)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		req.ContentLength = contentLen
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// Seed 40-byte file within 100-byte quota.
	orig := bytes.Repeat([]byte("A"), 40)
	resp, body := doPut("/keep.txt", orig, int64(len(orig)))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed PUT failed: %d %s", resp.StatusCode, body)
	}

	// Unknown-length PUT for new file exceeding remaining quota (80 > 60) -> 507.
	resp, body = doPut("/overflow.txt", bytes.Repeat([]byte("B"), 80), -1)
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 for unknown-length PUT exceeding quota, got %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(root, "overflow.txt")); !os.IsNotExist(err) {
		t.Fatal("over-quota unknown-length PUT created target file")
	}
	if used := dirSize(root); used > 100 {
		t.Fatalf("disk usage %d exceeded quota 100", used)
	}

	// Unknown-length PUT replacing existing file with 120 bytes (> 100 quota) -> 507, existing file intact!
	resp, body = doPut("/keep.txt", bytes.Repeat([]byte("C"), 120), -1)
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 for over-quota replacement PUT, got %d %s", resp.StatusCode, body)
	}
	got, err := os.ReadFile(filepath.Join(root, "keep.txt"))
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("existing file corrupted after over-quota PUT: got=%q err=%v", string(got), err)
	}

	// Unknown-length PUT replacing existing file with 90 bytes (<= 100 quota) -> 201!
	within := bytes.Repeat([]byte("D"), 90)
	resp, body = doPut("/keep.txt", within, -1)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for within-quota replacement PUT, got %d %s", resp.StatusCode, body)
	}
	got, _ = os.ReadFile(filepath.Join(root, "keep.txt"))
	if !bytes.Equal(got, within) {
		t.Fatalf("expected updated content, got len=%d", len(got))
	}

	// Part 2: Unknown-length oversize chunk at non-tail offset must NOT corrupt existing partial progress.
	root2, base2 := startTestNAS(t, Options{})
	doChunk := func(query string, body io.Reader, contentLen int64) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base2+"/_norain/chunk?"+query, body)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		req.ContentLength = contentLen
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	part1 := []byte("0123456789abcdef0123456789abcd") // 30 bytes
	part2 := []byte("-tail-chunk")
	fullData := append(append([]byte(nil), part1...), part2...)
	sum := sha256.Sum256(fullData)
	shaHex := hex.EncodeToString(sum[:])

	resp, body = doChunk("path=resume.bin&offset=0", bytes.NewReader(part1), int64(len(part1)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chunk 1 failed: %d %s", resp.StatusCode, body)
	}
	// Send unknown-length chunk > 16 MiB at non-tail offset=10 -> must be rejected with 413 without truncating/corrupting part1!
	oversize := make([]byte, (16<<20)+1024)
	resp, body = doChunk("path=resume.bin&offset=10", unknownLenReader{r: bytes.NewReader(oversize)}, -1)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversize unknown-length chunk at offset=10, got %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(filepath.Join(root2, "resume.bin.norain.part")); !os.IsNotExist(err) {
		t.Fatalf("unexpected sibling .norain.part created in user root")
	}
	stagingDir := filepath.Join(root2, ".norain-staging")
	stgEntries, err := os.ReadDir(stagingDir)
	if err != nil {
		t.Fatalf("read staging dir: %v", err)
	}
	var partFiles []string
	for _, e := range stgEntries {
		if strings.HasSuffix(e.Name(), ".part") {
			partFiles = append(partFiles, e.Name())
		}
	}
	if len(partFiles) != 1 {
		t.Fatalf("expected 1 staging .part file, got %v", partFiles)
	}
	partOnDisk, err := os.ReadFile(filepath.Join(stagingDir, partFiles[0]))
	if err != nil || !bytes.Equal(partOnDisk, part1) {
		t.Fatalf("partial progress corrupted: got=%q want=%q err=%v", string(partOnDisk), string(part1), err)
	}
	// Now upload valid part2 at offset=30 and commit -> succeeds with exact fullData!
	resp, body = doChunk(fmt.Sprintf("path=resume.bin&offset=%d&final=1&total_size=%d&sha256=%s", len(part1), len(fullData), shaHex), bytes.NewReader(part2), int64(len(part2)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("final chunk failed after rejected oversize chunk: %d %s", resp.StatusCode, body)
	}
	finalGot, err := os.ReadFile(filepath.Join(root2, "resume.bin"))
	if err != nil || !bytes.Equal(finalGot, fullData) {
		t.Fatalf("final file mismatch: got=%q want=%q err=%v", string(finalGot), string(fullData), err)
	}
}
