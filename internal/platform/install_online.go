package platform

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// DownloadVerified downloads a release binary strictly over HTTPS TLS 1.3 and
// verifies its SHA-256 digest before returning the temp file path.
func DownloadVerified(rawURL, expectedSHA256 string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawURL)), "https://") {
		return "", errors.New("POLICY_DENIED") // strictly HTTPS only
	}
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(want) != 64 {
		return "", errors.New("INVALID_ARGUMENT") // mandatory SHA-256 digest
	}
	client := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
			},
		},
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return "", errors.New("TARGET_UNAVAILABLE")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("TARGET_UNAVAILABLE")
	}
	f, err := os.CreateTemp("", "norain-online-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	h := sha256.New()
	// Bound download size to 128 MiB
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 128<<20))
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		os.Remove(tmp)
		return "", errors.New("CHANNEL_FAILED")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		os.Remove(tmp)
		return "", errors.New("INTEGRITY_MISMATCH")
	}
	return tmp, nil
}
