//go:build !norain_guest

package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"norain.local/norain/internal/nrp"
)

func TestCrossResetRequiresCompleteResults(t *testing.T) {
	summary := nrp.Object{"initiator": "C1", "file_read": "approved", "file_write": "approved", "transfer_send_initiator_tcp_close": "WSAECONNRESET"}
	hash := strings.Repeat("0", 64)
	for action, size := range map[string]int{"transfer_send": pushBytes, "transfer_get": pullBytes} {
		summary[action] = nrp.Object{"action": action, "status": "completed", "task_id": "test", "tls": "TLS1.3", "path": "direct",
			"verified_bytes": float64(size), "windows_sha256": hash, "linux_sha256": hash}
	}
	if err := validateSummary(summary, "C1"); err != nil {
		t.Fatal(err)
	}
	tx := summary["transfer_send"].(nrp.Object)
	for field, bad := range (nrp.Object{"status": "unknown", "task_id": "", "verified_bytes": float64(1), "linux_sha256": "wrong"}) {
		old := tx[field]
		tx[field] = bad
		if validateSummary(summary, "C1") == nil {
			t.Fatalf("accepted invalid %s after reset", field)
		}
		tx[field] = old
	}
}

func TestCrossRejectsMalformedSerialAndUnrelatedReset(t *testing.T) {
	// Even the same numeric Windows error on the serial link must be fatal.
	for _, source := range []io.Reader{
		iotest.ErrReader(syscall.Errno(10054)),
		iotest.ErrReader(syscall.ECONNRESET),
		bytes.NewReader([]byte{0, 0, 0, 1, 2}),
		bytes.NewReader([]byte{0, 0, 0, 8, 1}),
	} {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
		if err != nil {
			listener.Close()
			t.Fatal(err)
		}
		peer, err := listener.AcceptTCP()
		listener.Close()
		client.Close()
		if err != nil {
			t.Fatal(err)
		}
		link := struct {
			io.Reader
			io.Writer
		}{source, io.Discard}
		if err := bridge(link, peer); err == nil || errors.Is(err, errLocalReset) {
			t.Fatalf("bad serial input accepted: %v", err)
		}
	}
}
