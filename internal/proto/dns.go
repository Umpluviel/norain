package proto

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BuildDNSQuery builds a minimal RFC 1035 A-record query for domain.
func BuildDNSQuery(id uint16, domain string) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, 0x0100) // RD=1
	b = binary.BigEndian.AppendUint16(b, 1)      // QDCOUNT=1
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)                             // root
	b = binary.BigEndian.AppendUint16(b, 1)      // QTYPE=A
	b = binary.BigEndian.AppendUint16(b, 1)      // QCLASS=IN
	return b
}

// ParseDNSQuestion extracts the query ID and lowercased domain name from an RFC 1035 message.
func ParseDNSQuestion(msg []byte) (uint16, string, error) {
	if len(msg) < 12 {
		return 0, "", errors.New("INVALID_DNS")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	pos := 12
	var labels []string
	for pos < len(msg) {
		l := int(msg[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(msg) {
			return 0, "", errors.New("INVALID_DNS")
		}
		labels = append(labels, strings.ToLower(string(msg[pos:pos+l])))
		pos += l
	}
	return id, strings.Join(labels, "."), nil
}

// BuildDNSAnswer builds a minimal RFC 1035 A-record response echoing the question with ip4.
func BuildDNSAnswer(query []byte, ip4 net.IP) []byte {
	v4 := ip4.To4()
	if len(query) < 12 || v4 == nil {
		return nil
	}
	resp := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
	// Answer: pointer to name at offset 12 (0xC00C), TYPE A, CLASS IN, TTL 60, RDLEN 4, IPv4
	resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	resp = append(resp, v4...)
	return resp
}

// SplitResolver routes domains matching splitSuffix strictly to internalRecords,
// and all others to defaultRecords, preventing cross-domain DNS leaks.
type SplitResolver struct {
	SplitSuffix     string
	InternalRecords map[string]string
	DefaultRecords  map[string]string
	mu              sync.Mutex
	InternalHits    int
	DefaultHits     int
}

func (r *SplitResolver) Resolve(query []byte) ([]byte, error) {
	_, name, err := ParseDNSQuestion(query)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sfx := strings.ToLower(strings.TrimPrefix(r.SplitSuffix, "."))
	if sfx != "" && (name == sfx || strings.HasSuffix(name, "."+sfx)) {
		r.InternalHits++
		if ipStr, ok := r.InternalRecords[name]; ok {
			return BuildDNSAnswer(query, net.ParseIP(ipStr)), nil
		}
		return nil, errors.New("NXDOMAIN")
	}
	r.DefaultHits++
	if ipStr, ok := r.DefaultRecords[name]; ok {
		return BuildDNSAnswer(query, net.ParseIP(ipStr)), nil
	}
	return nil, errors.New("NXDOMAIN")
}

// ServeDoT runs an RFC 7858 DNS-over-TLS 1.3 server.
func ServeDoT(ctx context.Context, listen string, tlsCfg *tls.Config, res *SplitResolver, ready func(string)) error {
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	rawLn, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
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
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var lBuf [2]byte
			if _, err := io.ReadFull(c, lBuf[:]); err != nil {
				return
			}
			qLen := binary.BigEndian.Uint16(lBuf[:])
			if qLen == 0 || qLen > 4096 {
				return
			}
			q := make([]byte, qLen)
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			ans, err := res.Resolve(q)
			if err != nil {
				return
			}
			var out []byte
			out = binary.BigEndian.AppendUint16(out, uint16(len(ans)))
			out = append(out, ans...)
			_, _ = c.Write(out)
		})
	}
	wg.Wait()
	return nil
}

// QueryDoT sends a DNS query over TLS 1.3 (RFC 7858).
func QueryDoT(addr string, tlsCfg *tls.Config, query []byte) ([]byte, error) {
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var msg []byte
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(query)))
	msg = append(msg, query...)
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	var lBuf [2]byte
	if _, err := io.ReadFull(c, lBuf[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lBuf[:]))
	_, err = io.ReadFull(c, resp)
	return resp, err
}

// ServeDoH runs an RFC 8484 DNS-over-HTTPS (TLS 1.3) server.
func ServeDoH(ctx context.Context, listen string, tlsCfg *tls.Config, res *SplitResolver, ready func(string)) error {
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	rawLn, err := net.Listen("tcp4", listen)
	if err != nil {
		return err
	}
	ln := tls.NewListener(rawLn, cfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ans, err := res.Resolve(q)
		if err != nil {
			http.Error(w, "nxdomain", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(ans)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if ready != nil {
		ready(ln.Addr().String())
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// QueryDoH sends an RFC 8484 DNS query over HTTPS TLS 1.3.
func QueryDoH(addr string, tlsCfg *tls.Config, query []byte) ([]byte, error) {
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg},
	}
	resp, err := client.Post("https://"+addr+"/dns-query", "application/dns-message", bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("DOH_FAILED")
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4096))
}
