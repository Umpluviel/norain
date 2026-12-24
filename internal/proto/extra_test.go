package proto

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrojanTLS13AndDNSSplitDoTDoH(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	dir := t.TempDir()
	certPEM, keyPEM, err := GenerateTLS([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "srv.crt")
	keyPath := filepath.Join(dir, "srv.key")
	_ = os.WriteFile(certPath, certPEM, 0644)
	_ = os.WriteFile(keyPath, keyPEM, 0600)
	srvTLS, err := LoadServerTLS(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := LoadClientTLS(certPath, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Trojan TLS 1.3
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyTrojan := make(chan string, 1)
	go ServeTrojan(ctx, "127.0.0.1:0", "trojan-secret", []string{echoAddr}, srvTLS, func(a string) { readyTrojan <- a })
	tAddr := <-readyTrojan

	conn, err := DialTrojan(ctx, tAddr, echoAddr, "trojan-secret", cliTLS)
	if err != nil {
		t.Fatalf("trojan dial failed: %v", err)
	}
	_, _ = conn.Write([]byte("hello-trojan"))
	buf := make([]byte, 12)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello-trojan" {
		t.Fatalf("trojan echo mismatch: %q err=%v", string(buf), err)
	}
	conn.Close()

	// 2. DNS Split + DoT (RFC 7858) + DoH (RFC 8484)
	res := &SplitResolver{
		SplitSuffix:     "corp.internal",
		InternalRecords: map[string]string{"db.corp.internal": "10.99.0.5"},
		DefaultRecords:  map[string]string{"example.org": "93.184.216.34"},
	}
	readyDoT := make(chan string, 1)
	go ServeDoT(ctx, "127.0.0.1:0", srvTLS, res, func(a string) { readyDoT <- a })
	dotAddr := <-readyDoT

	qInt := BuildDNSQuery(0x1234, "db.corp.internal")
	ansDoT, err := QueryDoT(dotAddr, cliTLS, qInt)
	if err != nil || len(ansDoT) < 4 || ansDoT[len(ansDoT)-4] != 10 || ansDoT[len(ansDoT)-1] != 5 {
		t.Fatalf("DoT answer mismatch: %x err=%v", ansDoT, err)
	}

	readyDoH := make(chan string, 1)
	go ServeDoH(ctx, "127.0.0.1:0", srvTLS, res, func(a string) { readyDoH <- a })
	dohAddr := <-readyDoH

	qPub := BuildDNSQuery(0x5678, "example.org")
	ansDoH, err := QueryDoH(dohAddr, cliTLS, qPub)
	if err != nil || len(ansDoH) < 4 || ansDoH[len(ansDoH)-4] != 93 || ansDoH[len(ansDoH)-1] != 34 {
		t.Fatalf("DoH answer mismatch: %x err=%v", ansDoH, err)
	}
	if res.InternalHits != 1 || res.DefaultHits != 1 {
		t.Fatalf("DNS split leak detected: internal=%d default=%d", res.InternalHits, res.DefaultHits)
	}
}
