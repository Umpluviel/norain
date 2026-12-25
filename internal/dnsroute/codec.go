package dnsroute

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"

	dns "golang.org/x/net/dns/dnsmessage"
)

var errReply = errors.New("DNS_INVALID_ANSWER")

func question(host string, typ dns.Type, doq bool) (dns.Question, uint16, []byte, error) {
	var id [2]byte
	if !doq {
		if _, err := rand.Read(id[:]); err != nil {
			return dns.Question{}, 0, nil, err
		}
	}
	name, err := dns.NewName(host + ".")
	if err != nil {
		return dns.Question{}, 0, nil, err
	}
	q := dns.Question{Name: name, Type: typ, Class: dns.ClassINET}
	m := dns.Message{Header: dns.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dns.Question{q}}
	b, err := m.Pack()
	return q, m.ID, b, err
}
func answers(b []byte, q dns.Question, id uint16) ([]netip.Addr, error) {
	var m dns.Message
	if m.Unpack(b) != nil || m.ID != id || !m.Response || m.OpCode != 0 || m.Truncated || m.RCode != dns.RCodeSuccess || len(m.Questions) != 1 || m.Questions[0] != q || len(m.Answers) > 128 {
		return nil, errReply
	}
	name := strings.ToLower(q.Name.String())
	seen := map[string]bool{}
	for range 12 {
		if seen[name] {
			return nil, errReply
		}
		seen[name] = true
		var ips []netip.Addr
		var next string
		for _, a := range m.Answers {
			if !strings.EqualFold(name, a.Header.Name.String()) {
				continue
			}
			if a.Header.Class != dns.ClassINET {
				return nil, errReply
			}
			switch v := a.Body.(type) {
			case *dns.CNAMEResource:
				if next != "" {
					return nil, errReply
				}
				next = strings.ToLower(v.CNAME.String())
			case *dns.AResource:
				if q.Type != dns.TypeA {
					return nil, errReply
				}
				ips = append(ips, netip.AddrFrom4(v.A))
			case *dns.AAAAResource:
				if q.Type != dns.TypeAAAA {
					return nil, errReply
				}
				ip := netip.AddrFrom16(v.AAAA)
				if ip.Is4In6() {
					return nil, errReply
				}
				ips = append(ips, ip)
			}
		}
		if next == "" {
			if len(ips) == 0 && len(m.Answers) > 0 {
				return nil, errReply
			}
			return ips, nil
		}
		if len(ips) > 0 {
			return nil, errReply
		}
		name = next
	}
	return nil, errReply
}
func frame(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
func readFrame(r io.Reader, fin bool) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(size[:])
	if n < 12 {
		return nil, errReply
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	if fin {
		if n, err := r.Read(size[:]); n != 0 || err != io.EOF {
			return nil, errReply
		}
	}
	return b, nil
}
