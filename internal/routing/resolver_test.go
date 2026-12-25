package routing

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// dnsPipe handles one length-prefixed DNS query over net.Pipe. No UDP/TCP
// listener or externally configured DNS server participates in this test.
func dnsPipe(conn net.Conn, missing bool, queries *atomic.Uint32) error {
	defer conn.Close()
	var size uint16
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return err
	}
	req := make([]byte, size)
	if _, err := io.ReadFull(conn, req); err != nil {
		return err
	}
	name := []byte("\x0cnorain-route\x04test\x00")
	pos := 12 + len(name)
	if len(req) < pos+4 || !bytes.Equal(req[12:pos], name) || binary.BigEndian.Uint16(req[pos+2:]) != 1 {
		return errors.New("unexpected DNS question")
	}
	qtype := binary.BigEndian.Uint16(req[pos:])
	var addr []byte
	switch qtype {
	case 1:
		queries.Or(1)
		addr = []byte{127, 0, 0, 1}
	case 28:
		queries.Or(2)
		addr = netip.IPv6Loopback().AsSlice()
	default:
		return errors.New("unexpected DNS record type")
	}
	// Mirror the query ID and question, omitting any EDNS options.
	reply := append([]byte{0, 0, req[0], req[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, req[12:pos+4]...)
	if missing {
		reply[5] = 0x83 // NXDOMAIN
	} else {
		reply[9] = 1
		reply = append(reply, 0xc0, 0x0c, 0, byte(qtype), 0, 1, 0, 0, 0, 0, 0, byte(len(addr)))
		reply = append(reply, addr...)
	}
	binary.BigEndian.PutUint16(reply, uint16(len(reply)-2))
	_, err := conn.Write(reply)
	return err
}

func TestDirectResolverWire(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "dual-stack", true: "nxdomain"}[missing], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var queries atomic.Uint32
			resolver := net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(context.Context, string, string) (net.Conn, error) {
				client, server := net.Pipe()
				go func() {
					if err := dnsPipe(server, missing, &queries); err != nil {
						t.Errorf("DNS fixture: %v", err)
					}
				}()
				return client, nil
			}}
			p := policy(t, "1 direct norain-route.test 8443", "1 direct 127.0.0.1 8443", "1 direct ::1 8443")
			got, err := p.Resolve(ctx, "norain-route.test:8443", "", resolver.LookupNetIP)
			if queries.Load() != 3 {
				t.Fatalf("expected A and AAAA, bitmask=%d err=%v", queries.Load(), err)
			}
			if missing {
				if !errors.Is(err, ErrDNS) || got != nil {
					t.Fatalf("NXDOMAIN got %v %v", got, err)
				}
				return
			}
			if err != nil || len(got) != 2 || !slices.Contains(got, netip.MustParseAddrPort("127.0.0.1:8443")) || !slices.Contains(got, netip.MustParseAddrPort("[::1]:8443")) {
				t.Fatalf("DNS result: %v %v", got, err)
			}
		})
	}
}
