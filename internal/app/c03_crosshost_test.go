//go:build norain_crosshost

package app

import (
	"fmt"
	"testing"

	"norain.local/norain/internal/nrp"
)

func c03Windows(t *testing.T, w *c17Wire) {
	sh, ch, signed := c03Issue(t, w.next(t, "c03-csr").Body)
	s, sa := c03Start(t, sh, "S1", "server")
	c1, a1 := c03Start(t, ch, "C1", "client")
	c03Register(t, c1, a1, fmt.Sprintf("S1@%d", sa.Port))
	c03Check(t, c1, a1, sa, "server")
	w.send(c17Frame{Kind: "c03-signed", Body: signed})
	port := w.next(t, "c03-port").Port
	if port < 1024 || port > 65535 {
		t.Fatal("invalid C2 callback port")
	}
	// C2 advertises its own temporary loopback port to S1 for callbacks.
	addr := w.bridge(t, fmt.Sprintf("127.0.0.1:%d", sa.Port), port, 1)
	c2, err := nrp.ParseAddress("C2@" + addr)
	if err != nil {
		t.Fatal(err)
	}
	w.send(c17Frame{Kind: "c03-ready"})
	w.next(t, "c03-registered")
	c03Check(t, s, sa, c2, "client")
	w.send(c17Frame{Kind: "c03-probed"})
	c03FilesWindows(t, w, c1, a1, s, sa)
	w.next(t, "c03-files-done")
	w.send(c17Frame{Kind: "c03-complete"})
}

func c03Linux(t *testing.T, w *c17Wire) {
	n, csr := c03Request(t)
	w.send(c17Frame{Kind: "c03-csr", Body: csr})
	c03Install(t, n, w.next(t, "c03-signed").Body)
	c2, a2 := c03Start(t, n.Home, "C2", "client")
	addr := w.bridge(t, fmt.Sprintf("127.0.0.1:%d", a2.Port), 0, -1)
	s, err := nrp.ParseAddress("S1@" + addr)
	if err != nil {
		t.Fatal(err)
	}
	w.send(c17Frame{Kind: "c03-port", Port: a2.Port})
	w.next(t, "c03-ready")
	c03Register(t, c2, a2, "S1@"+addr)
	c03Check(t, c2, a2, s, "server")
	w.send(c17Frame{Kind: "c03-registered"})
	w.next(t, "c03-probed")
	c03FilesLinux(t, w, c2, a2)
	w.send(c17Frame{Kind: "c03-files-done"})
	w.next(t, "c03-complete")
}
