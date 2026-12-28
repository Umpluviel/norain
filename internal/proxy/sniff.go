package proxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"time"
)

// peek reads the first bytes of a client connection so the original domain can
// be recovered (TLS SNI or HTTP Host) before dialing the exit.
func (e *Engine) peek(c net.Conn, port uint16) []byte {
	wait := 200 * time.Millisecond
	if port == 443 || port == 80 || port == 8443 || port == 8080 {
		wait = 1500 * time.Millisecond
	}
	if d, ok := c.(interface{ SetReadDeadline(time.Time) error }); ok {
		d.SetReadDeadline(time.Now().Add(wait))
		defer d.SetReadDeadline(time.Time{})
	}
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 2048)
	for len(buf) < 16384 {
		n, err := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if sniffHost(buf) != "" {
				break
			}
			if buf[0] != 0x16 {
				if mayBeHTTP(buf) && !bytes.Contains(buf, []byte("\r\n\r\n")) {
					continue
				}
				break
			}
			if len(buf) < 5 {
				continue
			}
			if buf[1] != 3 {
				break
			}
			need := 5 + int(binary.BigEndian.Uint16(buf[3:5]))
			if len(buf) >= need || need > 16384 {
				break
			}
		}
		if err != nil {
			break
		}
	}
	return buf
}

func mayBeHTTP(b []byte) bool {
	for _, method := range []string{"GET ", "POST ", "PUT ", "OPTIONS ", "HEAD ", "DELETE ", "PATCH ", "CONNECT ", "TRACE "} {
		if bytes.HasPrefix(b, []byte(method)) || bytes.HasPrefix([]byte(method), b) {
			return true
		}
	}
	return false
}

// sniffHost extracts the original host name from the first packet: TLS SNI or
// the HTTP Host header. Empty means the domain is unknown.
func sniffHost(b []byte) string {
	if len(b) >= 5 && b[0] == 0x16 && b[1] == 3 {
		return tlsSNI(b)
	}
	if !mayBeHTTP(b) {
		return ""
	}
	line, rest, ok := bytes.Cut(b, []byte("\n"))
	if !ok || !bytes.Contains(line, []byte(" HTTP/1.")) {
		return ""
	}
	for len(rest) > 0 {
		line, rest, ok = bytes.Cut(rest, []byte("\n"))
		if !ok || len(bytes.TrimSpace(line)) == 0 {
			break
		}
		key, value, found := bytes.Cut(line, []byte(":"))
		if found && bytes.EqualFold(key, []byte("host")) {
			return cleanHost(string(value))
		}
	}
	return ""
}

func cleanHost(s string) string {
	s = strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String()
	}
	if len(s) == 0 || len(s) > 253 {
		return ""
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return ""
		}
	}
	if strings.Contains(s, "..") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "-") {
		return ""
	}
	return s
}

func tlsSNI(b []byte) string {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 3 {
		return ""
	}
	end := 5 + int(binary.BigEndian.Uint16(b[3:5]))
	if end > len(b) {
		return ""
	}
	p := b[5:end]
	if len(p) < 4 || p[0] != 0x01 {
		return ""
	}
	hsLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	if hsLen > len(p)-4 {
		return ""
	}
	p = p[4 : 4+hsLen]
	if len(p) < 35 {
		return ""
	}
	i := 2 + 32
	sess := int(p[i])
	i++
	if i+sess+2 > len(p) {
		return ""
	}
	i += sess
	cs := int(binary.BigEndian.Uint16(p[i:]))
	i += 2
	if i+cs+1 > len(p) {
		return ""
	}
	i += cs
	i += 1 + int(p[i])
	if i+2 > len(p) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(p[i:]))
	i += 2
	if i+extLen > len(p) {
		return ""
	}
	exts := p[i : i+extLen]
	for len(exts) >= 4 {
		typ := binary.BigEndian.Uint16(exts[:2])
		l := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if l > len(exts) {
			return ""
		}
		data := exts[:l]
		exts = exts[l:]
		if typ != 0 {
			continue
		}
		if len(data) < 2 {
			return ""
		}
		listLen := int(binary.BigEndian.Uint16(data[:2]))
		if 2+listLen > len(data) {
			return ""
		}
		e := data[2 : 2+listLen]
		for len(e) >= 3 {
			nameType := e[0]
			nl := int(binary.BigEndian.Uint16(e[1:3]))
			e = e[3:]
			if nl > len(e) {
				return ""
			}
			if nameType == 0 {
				return cleanHost(string(e[:nl]))
			}
			e = e[nl:]
		}
	}
	return ""
}
