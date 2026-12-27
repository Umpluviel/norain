package desktop

import (
	"net"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/nrp"
)

func loopInterface(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback != 0 {
			return iface.Name
		}
	}
	t.Fatal("loopback unavailable")
	return ""
}

func TestDesktopAdapterPlanAndChangedPreview(t *testing.T) {
	root := lab(t)
	f := initial(filepath.Join(root, "C1"), "")
	f.OutboundInterface = loopInterface(t)
	f.Allow, f.Listen = "public", "0"
	opts, err := f.forwardOptions()
	if err != nil || opts["--bind-interface"] != f.OutboundInterface {
		t.Fatalf("binding lost: %v %v", opts, err)
	}
	c := controller{lifetime: t.Context()}
	defer c.close()
	if v := c.update("plan", f); !strings.Contains(v.Notice, f.OutboundInterface) || c.preview == nil {
		t.Fatalf("missing interface preview: %+v", v)
	}
	f.OutboundInterface = ""
	if v := c.update("proxy", f); !strings.Contains(v.Notice, "PREVIEW_CHANGED") || c.forward.done != nil {
		t.Fatalf("changed binding applied: %+v", v)
	}
	f.OutboundInterface = loopInterface(t)
	if v := c.update("start", f); !v.Owned || !strings.Contains(v.Node, f.OutboundInterface) {
		t.Fatalf("node binding: %+v", v)
	}
	f.OutboundInterface = ""
	if v := c.update("plan", f); !strings.Contains(v.Notice, "OUTBOUND_INTERFACE_CHANGED") {
		t.Fatalf("running node binding changed: %+v", v)
	}
	f.OutboundInterface = loopInterface(t)
	for _, protocol := range append(protocols[1:], profileProtocol) {
		f.Protocol = protocol
		if _, err := f.forwardOptions(); err == nil || err.Error() != "BOUND_INTERFACE_REQUIRES_TCP" {
			t.Fatalf("unsupported binding %s: %v", protocol, err)
		}
	}
}

func TestDesktopLaunchIsPrefillOnly(t *testing.T) {
	home := filepath.Join(t.TempDir(), "not-created")
	f, err := launchInput(home, "", LaunchOptions{PublicPeer: "S1@1.1.1.1:39000", Listen: "0", OutboundInterface: loopInterface(t)})
	if err != nil || f.Endpoint != "S1" || f.Allow != "public" || f.Peer != "S1" || f.Listen != "0" {
		t.Fatalf("prefill: %+v %v", f, err)
	}
	if _, err := nrp.Load(home); err == nil {
		t.Fatal("launch created an identity")
	}
	for _, peer := range []string{"S1@example.org:39000", "S1@127.0.0.1:39000", "S1@10.0.0.1:39000"} {
		if _, err := launchInput(home, "", LaunchOptions{PublicPeer: peer}); err == nil {
			t.Fatalf("invalid public address %s", peer)
		}
	}
	choices := outboundInterfaces("missing-test-interface")
	if choices[0].Name != "" || choices[len(choices)-1].Name != "missing-test-interface" {
		t.Fatal("missing choice silently defaulted")
	}
}

func TestDesktopPublicConnectRequiresPublicNumericAddress(t *testing.T) {
	root := lab(t)
	c := controller{lifetime: t.Context()}
	defer c.close()
	f := initial(filepath.Join(root, "C1"), "")
	for _, address := range []string{"S1@127.0.0.1:39000", "S1@example.org:39000", "S1@10.0.0.1:39000"} {
		f.Locator = address
		if v := c.update("publicConnect", f); v.Owned || !strings.Contains(v.Notice, "PUBLIC_EXIT_ADDRESS_REQUIRED") {
			t.Fatalf("unexpected public connect: %+v", v)
		}
	}
}
