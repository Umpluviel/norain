package app

import (
	"net"
	"testing"
)

func TestPublicConnectionOptions(t *testing.T) {
	interfaces, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	var loop string
	for _, i := range interfaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback != 0 {
			loop = i.Name
			break
		}
	}
	if loop == "" {
		t.Fatal("missing test loopback")
	}
	out, e := Execute("C1", []string{"proxy", "forward", "--protocol", "nrp", "--endpoint", "S1", "--allow", "public", "--bind-interface", loop, "--dry-run"})
	if e != nil || out["outbound_interface"] != loop || out["network_io"] != false {
		t.Fatalf("%v %v", out, e)
	}
	out, e = Execute("S1", []string{"start", "--port", "0", "--port-range", "39000:40000", "--dry-run"})
	if e != nil || out["port_range"] != "39000:40000" || out["network_io"] != false {
		t.Fatalf("%v %v", out, e)
	}
	for _, args := range [][]string{
		{"status", "--bind-interface", loop},
		{"start", "--port-range", "39000:40000", "--dry-run"},
		{"start", "--port", "12345", "--port-range", "39000:40000", "--dry-run"},
		{"start", "--port", "0", "--port-range", "40000:39000", "--dry-run"},
		{"start", "--bind-interface", "norain-interface-that-does-not-exist", "--dry-run"},
		{"proxy", "forward", "--protocol", "http", "--endpoint", "127.0.0.1:12345", "--bind-interface", loop, "--dry-run"},
		{"proxy", "forward", "--protocol", "nrp", "--endpoint", "S1", "--allow", "public", "--transport", "auto", "--bind-interface", loop, "--dry-run"},
	} {
		if _, e := Execute("C1", args); e == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
