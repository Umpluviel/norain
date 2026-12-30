package multitun

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"testing"
)

func packet(t *testing.T, raw string) []byte {
	t.Helper()
	p, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Fixed byte-level fixtures include the IPv4 and transport checksums.
// Peer 21 on interface slot 3 is mapped to host 21 in the original mesh.
func TestTranslate(t *testing.T) {
	local := netip.MustParseAddr("198.19.3.9")
	for _, tc := range []struct {
		name        string
		outbound    bool
		input, want string
	}{
		{"echo", true,
			"4500001f1234400040019665c6130309c61303150800f3af004d0001010203",
			"4500001f12344000400114090a4200090a4200150800f3af004d0001010203"},
		{"echo reply", false,
			"4500001f12344000400114090a4200150a4200090000fbaf004d0001010203",
			"4500001f1234400040019665c6130315c61303090000fbaf004d0001010203"},
		{"TCP with options", true,
			"4500002f1234400040069650c6130309c6130315040100500c03040519060708601811220193000001010101616263",
			"4500002f12344000400613f40a4200090a420015040100500c03040519060708601811227f36000001010101616263"},
		{"TCP inbound", false,
			"4500002f12344000400613f40a4200150a420009040100500c03040519060708601811227f36000001010101616263",
			"4500002f1234400040069650c6130315c6130309040100500c03040519060708601811220193000001010101616263"},
		{"UDP inbound", false,
			"4500001f12344000401113f90a4200150a42000904010035000bdcfb040506",
			"4500001f1234400040119655c6130315c613030904010035000b5f58040506"},
		{"UDP omitted checksum", true,
			"4500001f1234400040119655c6130309c613031504010035000b0000040506",
			"4500001f12344000401113f90a4200090a42001504010035000b0000040506"},
		{"UDP computed zero is sent as all ones", true,
			"4500001f1234400040119655c6130309c613031504010035000b825ce70000",
			"4500001f12344000401113f90a4200090a42001504010035000bffffe70000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := packet(t, tc.input)
			if !Translate(p, local, tc.outbound) || !bytes.Equal(p, packet(t, tc.want)) {
				t.Fatalf("got %x, want %s", p, tc.want)
			}
		})
	}
}

func rejectPacket(t *testing.T, p []byte, local netip.Addr, outbound bool) {
	t.Helper()
	before := bytes.Clone(p)
	if Translate(p, local, outbound) || !bytes.Equal(before, p) {
		t.Fatalf("accepted or modified %x for %s", before, local)
	}
}

func TestTranslateIsolatesSlotsAndLocalHosts(t *testing.T) {
	local := netip.MustParseAddr("198.19.3.9")
	for name, encoded := range map[string]string{
		"self":                     "4500001f1234400040019671c6130309c61303090800f3af004d0001010203",
		"network":                  "4500001f123440004001967ac6130309c61303000800f3af004d0001010203",
		"broadcast":                "4500001f123440004001957bc6130309c61303ff0800f3af004d0001010203",
		"wrong destination slot":   "4500001f1234400040019565c6130309c61304150800f3af004d0001010203",
		"another member as source": "4500001f1234400040019666c6130308c61303150800f3af004d0001010203",
	} {
		t.Run(name, func(t *testing.T) { rejectPacket(t, packet(t, encoded), local, true) })
	}
	rejectPacket(t, packet(t, "4500001f123440004001140a0a4200150a4200080800f3af004d0001010203"), local, false)
	rejectPacket(t, packet(t, "4500001f12344000400113090a4201150a4200090800f3af004d0001010203"), local, false)
	reply := packet(t, "4500001f12344000400114090a4200150a4200090000fbaf004d0001010203")
	for _, ip := range []string{"198.19.0.9", "198.19.255.9", "198.19.4.21", "198.18.3.9", "10.66.0.9", "::ffff:198.19.3.9", "::1"} {
		t.Run(ip, func(t *testing.T) { rejectPacket(t, reply, netip.MustParseAddr(ip), false) })
	}
	rejectPacket(t, reply, netip.Addr{}, false)
}

func TestTranslateMalformedFrames(t *testing.T) {
	local := netip.MustParseAddr("198.19.3.9")
	// Bad fields have otherwise correct checksums so each guard is exercised.
	for name, encoded := range map[string]string{
		"empty":                     "",
		"bad IPv4 checksum":         "4500001f1234400040010000c6130309c61303150800f3af004d0001010203",
		"bad ICMP checksum":         "4500001f1234400040019665c6130309c61303150800f3af004d0001010204",
		"bad TCP checksum":          "4500002f1234400040069650c6130309c6130315040100500c03040519060708601811220193000001010101616264",
		"bad UDP checksum":          "4500001f1234400040119655c6130309c613031504010035000b5f58040507",
		"TTL zero":                  "4500001f123440000001d665c6130309c61303150800f3af004d0001010203",
		"reserved flag":             "4500001f1234800040015665c6130309c61303150800f3af004d0001010203",
		"first fragment":            "4500001f123420004001b665c6130309c61303150800f3af004d0001010203",
		"fragment offset":           "4500001f123400014001d664c6130309c61303150800f3af004d0001010203",
		"missing byte":              "450000201234400040019664c6130309c61303150800f3af004d0001010203",
		"trailing byte":             "4500001e1234400040019666c6130309c61303150800f3af004d0001010203",
		"IPv4 options":              "4600001f1234400040019565c6130309c61303150800f3af004d0001010203",
		"invalid ICMP code":         "4500001f1234400040019665c6130309c61303150801f3ae004d0001010203",
		"ICMP redirect":             "4500001f1234400040019665c6130309c61303150500f6af004d0001010203",
		"unknown protocol":          "4500001f123440004059960dc6130309c613031508000000004d0001010203",
		"TCP truncated header":      "4500002f1234400040069650c6130309c6130315040100500c03040519060708401811222193000001010101616263",
		"TCP data offset too large": "4500002f1234400040069650c6130309c6130315040100500c03040519060708f01811227192000001010101616263",
		"UDP truncated":             "4500001f1234400040119655c6130309c613031504010035000f5f54040506",
		"UDP trailing data":         "4500001f1234400040119655c6130309c61303150401003500095f5a040506",
		"UDP reserved destination":  "4500001f1234400040119655c6130309c613031504010000000b5f8d040506",
		"TCP reserved port":         "4500002f1234400040069650c6130309c6130315000000500c03040519060708601811220594000001010101616263",
	} {
		t.Run(name, func(t *testing.T) { rejectPacket(t, packet(t, encoded), local, true) })
	}
}
