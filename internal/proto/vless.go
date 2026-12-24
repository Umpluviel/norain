package proto

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

func parseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, errors.New("INVALID_ARGUMENT")
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, errors.New("INVALID_ARGUMENT")
	}
	copy(out[:], b)
	return out, nil
}

// ServeVLESS runs a TLS 1.3 VLESS v0 server (plaintext VLESS is strictly rejected).
func ServeVLESS(ctx context.Context, listen, uuidStr string, allow []string, tlsCfg *tls.Config, ready func(string)) error {
	if tlsCfg == nil || len(allow) == 0 {
		return errors.New("INVALID_ARGUMENT")
	}
	wantUUID, err := parseUUID(uuidStr)
	if err != nil {
		return err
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
			var hdr [18]byte // version(1) + uuid(16) + addonLen(1)
			if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0 {
				return
			}
			if subtle.ConstantTimeCompare(hdr[1:17], wantUUID[:]) != 1 {
				return
			}
			if hdr[17] > 0 {
				if _, err := io.CopyN(io.Discard, c, int64(hdr[17])); err != nil {
					return
				}
			}
			var cmdPortAtyp [4]byte // cmd(1) + port(2) + atyp(1)
			if _, err := io.ReadFull(c, cmdPortAtyp[:]); err != nil || cmdPortAtyp[0] != 1 {
				return
			}
			port := int(binary.BigEndian.Uint16(cmdPortAtyp[1:3]))
			var host string
			switch cmdPortAtyp[3] {
			case 1: // IPv4
				var ip [4]byte
				if _, err := io.ReadFull(c, ip[:]); err != nil {
					return
				}
				host = net.IP(ip[:]).String()
			case 2: // Domain
				var l [1]byte
				if _, err := io.ReadFull(c, l[:]); err != nil || l[0] == 0 {
					return
				}
				d := make([]byte, l[0])
				if _, err := io.ReadFull(c, d); err != nil {
					return
				}
				host = string(d)
			case 3: // IPv6
				var ip [16]byte
				if _, err := io.ReadFull(c, ip[:]); err != nil {
					return
				}
				host = net.IP(ip[:]).String()
			default:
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
			if _, err := c.Write([]byte{0x00, 0x00}); err != nil {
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

// DialVLESS connects to a TLS 1.3 VLESS v0 server.
func DialVLESS(ctx context.Context, endpoint, target, uuidStr string, tlsCfg *tls.Config) (net.Conn, error) {
	if tlsCfg == nil {
		return nil, errors.New("INVALID_TLS_CONFIG")
	}
	uid, err := parseUUID(uuidStr)
	if err != nil {
		return nil, err
	}
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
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
	buf := make([]byte, 0, 64)
	buf = append(buf, 0x00)
	buf = append(buf, uid[:]...)
	buf = append(buf, 0x00, 0x01, byte(port>>8), byte(port))
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 1)
			buf = append(buf, ip4...)
		} else {
			buf = append(buf, 3)
			buf = append(buf, ip.To16()...)
		}
	} else {
		buf = append(buf, 2, byte(len(host)))
		buf = append(buf, host...)
	}
	if _, err := conn.Write(buf); err != nil {
		conn.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[0] != 0 {
		conn.Close()
		return nil, errors.New("INCOMPATIBLE")
	}
	return conn, nil
}

// ExportVLESSURI generates a standard vless:// TLS URI.
func ExportVLESSURI(uuidStr, host string, port int, sni, tag string) string {
	u := fmt.Sprintf("vless://%s@%s:%d?encryption=none&security=tls&sni=%s", uuidStr, host, port, sni)
	if tag != "" {
		u += "#" + tag
	}
	return u
}
