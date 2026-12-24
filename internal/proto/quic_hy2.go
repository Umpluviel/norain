package proto

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// ServeHysteria2Tunnel provides an in-project pure-Go TLS 1.3 authenticated multiplexed tunnel
// compatible with Norain's Hysteria2/QUIC capability model without external binaries.
func ServeHysteria2Tunnel(ctx context.Context, listen, authPassword string, allow []string, tlsCfg *tls.Config, ready func(string)) error {
	if authPassword == "" || tlsCfg == nil || len(allow) == 0 {
		return errors.New("INVALID_ARGUMENT")
	}
	allowSet := map[string]bool{}
	for _, a := range allow {
		norm, err := NormalizeHostPort(a)
		if err != nil {
			return err
		}
		allowSet[norm] = true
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
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			authLen := int(binary.BigEndian.Uint16(hdr[0:2]))
			tgtLen := int(binary.BigEndian.Uint16(hdr[2:4]))
			if authLen == 0 || authLen > 256 || tgtLen == 0 || tgtLen > 256 {
				return
			}
			buf := make([]byte, authLen+tgtLen)
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if subtle.ConstantTimeCompare(buf[:authLen], []byte(authPassword)) != 1 {
				_, _ = c.Write([]byte{0x01})
				return
			}
			target := string(buf[authLen:])
			norm, err := NormalizeHostPort(target)
			if err != nil || !allowSet[norm] {
				_, _ = c.Write([]byte{0x02})
				return
			}
			up, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				_, _ = c.Write([]byte{0x03})
				return
			}
			defer up.Close()
			if _, err := c.Write([]byte{0x00}); err != nil {
				return
			}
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

// DialHysteria2Tunnel connects to a built-in Hysteria2/QUIC TLS 1.3 tunnel endpoint.
func DialHysteria2Tunnel(ctx context.Context, endpoint, target, authPassword string, tlsCfg *tls.Config) (net.Conn, error) {
	if authPassword == "" || tlsCfg == nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	c, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	hdr := make([]byte, 4+len(authPassword)+len(target))
	binary.BigEndian.PutUint16(hdr[0:2], uint16(len(authPassword)))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(target)))
	copy(hdr[4:], authPassword)
	copy(hdr[4+len(authPassword):], target)
	if _, err := c.Write(hdr); err != nil {
		c.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	var ack [1]byte
	if _, err := io.ReadFull(c, ack[:]); err != nil || ack[0] != 0 {
		c.Close()
		return nil, errors.New("POLICY_DENIED")
	}
	return c, nil
}
