package proto

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

func trojanHash(password string) []byte {
	sum := sha256.Sum224([]byte(password))
	out := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(out, sum[:])
	return out
}

// ServeTrojan runs a TLS 1.3 Trojan server with SHA-224 auth and explicit target allowlist.
func ServeTrojan(ctx context.Context, listen, password string, allow []string, tlsCfg *tls.Config, ready func(string)) error {
	if password == "" || tlsCfg == nil || len(allow) == 0 {
		return errors.New("INVALID_ARGUMENT")
	}
	allowSet := map[string]bool{}
	for _, a := range allow {
		n, err := NormalizeHostPort(a)
		if err != nil {
			return err
		}
		allowSet[n] = true
	}
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	rawLn, err := net.Listen("tcp4", listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	ln := tls.NewListener(rawLn, cfg)
	defer ln.Close()
	if ready != nil {
		ready(ln.Addr().String())
	}
	wantHash := trojanHash(password)
	var wg sync.WaitGroup
	wg.Go(func() { <-ctx.Done(); ln.Close() })

	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		wg.Go(func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			var hdr [58]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			if subtle.ConstantTimeCompare(hdr[:56], wantHash) != 1 || hdr[56] != '\r' || hdr[57] != '\n' {
				return
			}
			var req [2]byte
			if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x01 {
				return
			}
			host, port, err := readSOCKS5Addr(c, req[1])
			if err != nil {
				return
			}
			var crlf [2]byte
			if _, err := io.ReadFull(c, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
				return
			}
			target := net.JoinHostPort(host, strconv.Itoa(port))
			norm, err := NormalizeHostPort(target)
			if err != nil || !allowSet[norm] {
				return
			}
			up, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			_ = c.SetDeadline(time.Time{})
			var rwg sync.WaitGroup
			rwg.Go(func() { _, _ = io.Copy(up, c) })
			_, _ = io.Copy(c, up)
			rwg.Wait()
		})
	}
	wg.Wait()
	return nil
}

// DialTrojan connects to a TLS 1.3 Trojan server with strict CA verification.
func DialTrojan(ctx context.Context, endpoint, target, password string, tlsCfg *tls.Config) (net.Conn, error) {
	if password == "" || tlsCfg == nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		conn.Close()
		return nil, errors.New("INVALID_ARGUMENT")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		conn.Close()
		return nil, errors.New("INVALID_ARGUMENT")
	}
	var buf []byte
	buf = append(buf, trojanHash(password)...)
	buf = append(buf, '\r', '\n', 0x01)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 0x01)
			buf = append(buf, ip4...)
		} else {
			buf = append(buf, 0x04)
			buf = append(buf, ip.To16()...)
		}
	} else {
		buf = append(buf, 0x03, byte(len(host)))
		buf = append(buf, host...)
	}
	buf = append(buf, byte(port>>8), byte(port), '\r', '\n')
	if _, err := conn.Write(buf); err != nil {
		conn.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	return conn, nil
}
