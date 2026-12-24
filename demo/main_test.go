package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestDemoReport(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(name, root)
	}
	var previous string
	for range 2 {
		var out bytes.Buffer
		if code := writeReport(&out, RunDemo()); code != 0 {
			t.Fatalf("exit %d: %s", code, out.Bytes())
		}
		var r Report
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Server != "S1" || !slices.Equal(r.Clients, []string{"C1", "C2"}) || r.Path != "direct" || r.Bytes != 65536 ||
			!digestPattern.MatchString(r.SHA256) || r.SHA256 == previous {
			t.Fatalf("bad report: %+v", r)
		}
		previous = r.SHA256
		wants := []string{"TLSv1.3", "C1=", "DENIED_NO_CONSENT", "S1 请求增量=0", r.SHA256[:16], "DENIED_REVOKED", "临时证书"}
		if len(r.Steps) != len(wants) {
			t.Fatalf("wrong steps: %+v", r.Steps)
		}
		for i, step := range r.Steps {
			if step.Name != stepNames[i] || !step.OK || !strings.Contains(step.Detail, wants[i]) {
				t.Errorf("step %d: %+v", i, step)
			}
		}
		ports := regexp.MustCompile(`(C[12])=127\.0\.0\.1:([0-9]+)`).FindAllStringSubmatch(r.Steps[1].Detail, -1)
		if len(ports) != 2 || ports[0][1] == ports[1][1] || ports[0][2] == ports[1][2] {
			t.Fatalf("bad ports: %v", ports)
		}
		for _, port := range ports {
			if !strings.Contains(r.Steps[0].Detail, port[1]+"(TLSv1.3, port="+port[2]+")") {
				t.Fatalf("registration not found: %v", port)
			}
		}
		if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
			t.Fatalf("temp cleanup: %v %v", files, err)
		}
	}
}

type faultyListener struct {
	net.Listener
	failAccept bool
}

func (f faultyListener) Accept() (net.Conn, error) {
	if f.failAccept {
		f.Listener.Close()
		return nil, errors.New("worker unavailable")
	}
	return f.Listener.Accept()
}

func (f faultyListener) Close() error {
	if f.failAccept {
		return nil
	}
	f.Listener.Close()
	return errors.New("cleanup failed")
}

func TestDemoFailureReport(t *testing.T) {
	for _, failure := range []string{"startup", "partial", "worker", "cleanup"} {
		t.Run(failure, func(t *testing.T) {
			var first net.Listener
			r := runDemo(func(network, addr string) (net.Listener, error) {
				if failure == "startup" || (first != nil && failure != "worker") {
					return nil, errors.New("startup failed")
				}
				ln, err := net.Listen(network, addr)
				if err != nil || first != nil {
					return ln, err
				}
				first = ln
				if failure == "worker" || failure == "cleanup" {
					return faultyListener{ln, failure == "worker"}, nil
				}
				return ln, nil
			})
			var out bytes.Buffer
			if code := writeReport(&out, r); code != 1 || !utf8.Valid(out.Bytes()) || !json.Valid(out.Bytes()) {
				t.Fatalf("exit %d: %q", code, out.Bytes())
			}
			want := "startup failed"
			if failure == "worker" {
				want = "worker unavailable"
			}
			if r.Bytes != 0 || r.SHA256 != "" || len(r.Steps) != 7 || !strings.Contains(r.Steps[0].Detail, want) {
				t.Fatal(r)
			}
			for i, step := range r.Steps[:6] {
				if step.OK || (i > 0 && !strings.Contains(step.Detail, "未执行")) {
					t.Errorf("unexpected step %d: %+v", i, step)
				}
			}
			last := r.Steps[6]
			if last.OK != (failure != "cleanup") || (!last.OK && !strings.Contains(last.Detail, "cleanup failed")) {
				t.Fatal(last)
			}
			if first != nil {
				if err := first.Close(); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("listener was left open: %v", err)
				}
			}
		})
	}
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := new(lab)
	t.Cleanup(func() {
		server, cleanup := l.close()
		if err := errors.Join(server, cleanup); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(l.temp); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("cleanup: %v", err)
		}
	})
	if err := l.setup(net.Listen); err != nil {
		t.Fatal(err)
	}
	return l
}

// Test the wire format independently of the demo's client.
func send(t *testing.T, c net.Conn, message any) response {
	t.Helper()
	data, ok := message.([]byte)
	if !ok {
		var err error
		data, err = json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	if _, err := c.Write(append(frame, data...)); err != nil {
		t.Fatal(err)
	}
	var n uint32
	if err := binary.Read(c, binary.BigEndian, &n); err != nil {
		t.Fatal(err)
	}
	if n == 0 || n > 16*1024 {
		t.Fatalf("bad control length %d", n)
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(c, raw); err != nil {
		t.Fatal(err)
	}
	var reply response
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

func dial(t *testing.T, caller, target *endpoint) net.Conn {
	t.Helper()
	c, err := caller.Dial(target.Device, target.port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestDirectoryChecksIdentityAndPort(t *testing.T) {
	l := newLab(t)
	if c, err := l.c1.Dial("C1", l.c2.port); err == nil {
		c.Close()
		t.Fatal("wrong server identity accepted")
	}
	query := func(req map[string]any, want string) {
		got := send(t, dial(t, l.c1, l.s1), req)
		if got != (response{Error: want}) {
			t.Fatalf("%v: %+v", req, got)
		}
	}
	query(map[string]any{"action": "register", "id": "C2", "port": 1234}, "IDENTITY_MISMATCH")
	for _, p := range []any{true, "1234", 1.5, nil, 0, 65536} {
		query(map[string]any{"action": "register", "id": "C1", "port": p}, "INVALID_PORT")
	}
	for _, id := range []string{"C1", "C2"} {
		query(map[string]any{"action": "query", "target": id}, "NOT_FOUND")
	}
}

func header(size, sha any) map[string]any {
	return map[string]any{"action": "transfer", "size": size, "sha256": sha}
}

func ready(t *testing.T, l *lab, req map[string]any) net.Conn {
	t.Helper()
	c := dial(t, l.c1, l.c2)
	if got := send(t, c, req); got != (response{OK: true, Code: "READY"}) {
		t.Fatal(got)
	}
	return c
}

func TestCachedPeerWhileDirectoryOffline(t *testing.T) {
	l := newLab(t)
	lookup := func() int {
		if _, err := l.locate(l.c2, l.c2); err != nil {
			t.Fatal(err)
		}
		port, err := l.locate(l.c1, l.c2)
		if err != nil {
			t.Fatal(err)
		}
		return port
	}
	port := lookup()
	l.second.grant("C1")
	data := bytes.Repeat([]byte{'x'}, 2*1024*1024)
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	for i := range 2 {
		if i == 1 {
			if err := l.s1.stop(); err != nil {
				t.Fatal(err)
			}
		}
		reply, err := transfer(l.c1, "C2", port, data, sum)
		if err != nil || reply != (response{OK: true, Code: "ACCEPTED", Bytes: len(data), SHA256: sum}) {
			t.Fatal(reply, err)
		}
	}
	l.second.revoke("C1")
	reply, err := transfer(l.c1, "C2", port, data, sum)
	if err != nil || reply.Code != "DENIED_REVOKED" || len(l.second.records()) != 2 {
		t.Fatal(reply, err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var replacement directory
	l.s1 = start(l.s1.Node, ln, replacement.handle)
	if lookup() != port || replacement.count() != 2 {
		t.Fatal("peer did not re-register")
	}
}

func TestRevokeInvalidatesPendingTransfer(t *testing.T) {
	l := newLab(t)
	data := []byte("abc")
	req := header(len(data), digest(data))
	for _, renew := range []bool{false, true} {
		l.second.grant("C1")
		c := ready(t, l, req)
		l.second.revoke("C1")
		if renew {
			l.second.grant("C1")
		}
		if got := send(t, c, data); got != (response{Code: "DENIED_REVOKED"}) || len(l.second.records()) != 0 {
			t.Fatal(got)
		}
	}
	if got := send(t, ready(t, l, req), data); !got.OK || got.Code != "ACCEPTED" || len(l.second.records()) != 1 {
		t.Fatal(got)
	}
}

func TestStopInterruptsRead(t *testing.T) {
	l := newLab(t)
	l.second.grant("C1")
	ready(t, l, header(3, strings.Repeat("0", 64)))
	before := time.Now()
	if err := l.c2.stop(); err != nil {
		t.Fatal(err)
	}
	if time.Since(before) >= 3*time.Second || len(l.second.records()) != 0 {
		t.Fatal("stop failed to interrupt pending transfer")
	}
}

func TestMalformedTransfer(t *testing.T) {
	l := newLab(t)
	l.second.grant("C1")
	data := []byte("abc")
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, req := range []map[string]any{header(true, sum), header(0, sum), header(maxPayload+1, sum), header(3, strings.Repeat("x", 64)), header(3, 123)} {
		if got := send(t, dial(t, l.c1, l.c2), req); got != (response{Code: "INVALID_HEADER"}) {
			t.Fatal(got)
		}
	}
	for _, req := range []map[string]any{header(2, sum), header(3, strings.Repeat("0", 64))} {
		if got := send(t, ready(t, l, req), data); got != (response{Code: "INTEGRITY_MISMATCH", Bytes: 3, SHA256: sum}) {
			t.Fatal(got)
		}
	}
	if len(l.second.records()) != 0 {
		t.Fatal("bad payload accepted")
	}
}
