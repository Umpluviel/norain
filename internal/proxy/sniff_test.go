package proxy

import "testing"

func clientHello(host string) []byte {
	name := []byte{0, byte(len(host) >> 8), byte(len(host))}
	name = append(name, host...)
	sni := append([]byte{byte(len(name) >> 8), byte(len(name))}, name...)
	ext := append([]byte{0, 0, byte(len(sni) >> 8), byte(len(sni))}, sni...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = append(body, 0, 2, 0x13, 0x01)
	body = append(body, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := []byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func TestSniffHost(t *testing.T) {
	if h := sniffHost(clientHello("Example.COM")); h != "example.com" {
		t.Fatalf("sni %q", h)
	}
	if h := sniffHost(clientHello("example.com")[:20]); h != "" {
		t.Fatalf("partial hello %q", h)
	}
	http := []byte("GET / HTTP/1.1\r\nHost: example.org:8080\r\nUser-Agent: x\r\n\r\n")
	if h := sniffHost(http); h != "example.org" {
		t.Fatalf("host %q", h)
	}
	if h := sniffHost([]byte{0x00, 0x01, 0x02}); h != "" {
		t.Fatalf("junk %q", h)
	}
	if h := sniffHost([]byte("GET / HTTP/1.1\r\nHost: bad host!\r\n\r\n")); h != "" {
		t.Fatalf("invalid %q", h)
	}
}
