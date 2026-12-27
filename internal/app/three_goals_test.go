package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/transfer"
)

func TestThreeGoals(t *testing.T) {
	runThreeGoals(t, t.TempDir(), nil)
}

func runThreeGoals(t *testing.T, serverRoot string, checkWrite func(server, client, src string, payload []byte)) {
	root := t.TempDir()
	server, client, ticket := filepath.Join(serverRoot, "owner"), filepath.Join(root, "joined"), filepath.Join(root, "invitation")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cli := func(role, home string, args ...string) Result {
		t.Helper()
		out, e := Execute(role, append(args, "--home", home))
		must(e)
		return out
	}
	owner := cli("S1", server, "network", "create", "hub", "--yes")
	sn, e := nrp.Load(server)
	must(e)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nrp" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected request")
		}
		fmt.Fprint(w, "via hub")
	}))
	defer origin.Close()
	target := origin.Listener.Addr().String()
	start := func(n *nrp.Node, policy nrp.TCPPolicy) (nrp.Address, func()) {
		ctx, cancel := context.WithCancel(t.Context())
		ready := make(chan nrp.Address, 1)
		done := make(chan error, 1)
		go func() { done <- nrp.ServeHostTCP(ctx, n, nrp.Host, 0, func(a nrp.Address) { ready <- a }, policy) }()
		select {
		case a := <-ready:
			stop := func() {
				if ctx.Err() == nil {
					cancel()
					must(<-done)
				}
			}
			t.Cleanup(stop)
			return a, stop
		case e := <-done:
			cancel()
			t.Fatal(e)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("startup")
		}
		panic("unreachable")
	}
	addr, _ := start(sn, nrp.TCPPolicy{Allow: map[string][]string{"desk": {target}}})
	locator := fmt.Sprintf("hub@127.0.0.1:%d", addr.Port)
	ready := make(chan struct{})
	issued := make(chan error, 1)
	go func() {
		_, e := nrp.Invite(t.Context(), sn, "desk", "127.0.0.1:0", locator, time.Minute, func(b []byte) error {
			err := os.WriteFile(ticket, b, 0600)
			close(ready)
			return err
		})
		issued <- e
	}()
	select {
	case <-ready:
	case e := <-issued:
		t.Fatal(e)
	case <-time.After(5 * time.Second):
		t.Fatal("invite timeout")
	}
	preview := cli("C1", client, "network", "join", "--input", ticket, "--dry-run")
	if preview["network_io"] != false || preview["server"] != locator {
		t.Fatal(preview)
	}
	if _, e := os.Stat(client); !os.IsNotExist(e) {
		t.Fatal("preview wrote identity")
	}
	data, e := os.ReadFile(ticket)
	must(e)
	var inv map[string]any
	must(json.Unmarshal(data, &inv))
	inv["Secret"] = nrp.ID()
	must(nrp.Save(ticket, inv))
	if _, e = Execute("C1", []string{"network", "join", "--input", ticket, "--home", client, "--yes"}); e == nil {
		t.Fatal("wrong secret accepted")
	}
	must(os.WriteFile(ticket, data, 0600))
	joined := cli("C1", client, "network", "join", "--input", ticket, "--yes")
	must(<-issued)
	if joined["network"] != owner["network"] || joined["device"] != "desk" {
		t.Fatal(joined)
	}
	if _, e = nrp.JoinNetwork(t.Context(), filepath.Join(root, "copy"), ticket, false); e == nil {
		t.Fatal("replay accepted")
	}
	cn, e := nrp.Load(client)
	must(e)
	register := func() func() {
		_, stop := start(cn, nrp.TCPPolicy{})
		for end := time.Now().Add(5 * time.Second); ; {
			if _, err := nrp.ResolveTCPExit(cn, "hub"); err == nil {
				return stop
			} else if time.Now().After(end) {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	stop := register()
	stop()
	cn, e = nrp.Load(client)
	must(e)
	if cn.Fingerprint != joined["fingerprint"] {
		t.Fatal("identity changed")
	}
	stop = register()
	t.Log("invited client registered again after restart")
	grant := func(action string) string {
		pending := cli("C1", client, "client", "hub", "request", action, "--ttl", "120")
		id := pending["grant"].(map[string]any)["id"].(string)
		cli("S1", server, "client", "approve", id)
		return id
	}
	if c, err := nrp.DialTCP(t.Context(), cn, addr, target); err == nil {
		c.Close()
		t.Fatal("joined with implicit proxy permission")
	}
	tcpID := grant("tcp_connect")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	proxyReady := make(chan string, 1)
	proxyDone := make(chan error, 1)
	go func() {
		_, e := serveProxyForward(ctx, "C1", map[string]string{"--home": client, "--protocol": "nrp", "--endpoint": "hub", "--allow": target, "--listen": "127.0.0.1:0"}, func(s string) { proxyReady <- s })
		proxyDone <- e
	}()
	var proxy string
	select {
	case proxy = <-proxyReady:
	case err := <-proxyDone:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("proxy timeout")
	}
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy}), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	checkHTTP := func() {
		resp, e := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(origin.URL + "/nrp")
		must(e)
		defer resp.Body.Close()
		b, e := io.ReadAll(resp.Body)
		must(e)
		if string(b) != "via hub" {
			t.Fatalf("proxy %d: %q", resp.StatusCode, b)
		}
	}
	checkHTTP()
	src := filepath.Join(root, "星图.bin")
	payload := bytes.Repeat([]byte("norain30"), 262144)
	must(os.WriteFile(src, payload, 0600))
	args := []string{"transfer", "send", "hub", src, "观测/星图.bin", "--limit-mbps", "8", "--home", client, "--op", "joint-transfer"}
	if _, err := Execute("C1", args); err == nil {
		t.Fatal("proxy grant allowed file")
	}
	folder := filepath.Join(root, "资料")
	must(os.Mkdir(folder, 0700))
	must(os.WriteFile(filepath.Join(folder, "星表.txt"), []byte("星表"), 0600))
	queued := cli("C1", client, "transfer", "queue", "hub", folder, src, "--limit-mbps", "8")
	batchID := queued["first_task"].(string)
	if queued["count"] != float64(2) {
		t.Fatal(queued)
	}
	waitTask := func(id string, ready func(transfer.TaskState) bool) transfer.TaskState {
		t.Helper()
		for deadline := time.Now().Add(12 * time.Second); ; {
			task, ok, err := transfer.GetTask(client, id)
			must(err)
			if ok && ready(task) {
				return task
			}
			if time.Now().After(deadline) {
				t.Fatalf("task timeout %+v", task)
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	waitTask(batchID, func(st transfer.TaskState) bool { return st.Status == "pending" && st.Error == "GRANT_REQUIRED" })
	cli("C1", client, "transfer", "pause", batchID)
	grant("file_write")
	if checkWrite != nil {
		checkWrite(server, client, src, payload)
	}
	sent := make(chan error, 1)
	go func() { _, e := Execute("C1", args); sent <- e }()
	for end := time.Now().Add(6 * time.Second); ; {
		st, ok, err := transfer.GetTask(client, "joint-transfer")
		must(err)
		if ok && st.Status == "running" && st.VerifiedBytes > 0 {
			break
		}
		select {
		case e := <-sent:
			t.Fatalf("early completion: %v", e)
		default:
		}
		if time.Now().After(end) {
			t.Fatalf("no progress %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	checkHTTP()
	inbox := cli("S1", server, "transfer", "inbox", "--live")
	if incoming, ok := inbox["incoming"].([]any); !ok || len(incoming) == 0 {
		t.Fatal("missing receive progress", inbox)
	}
	cancel()
	must(<-proxyDone)
	must(<-sent)
	dest := filepath.Join(server, "files", "观测", "星图.bin")
	got, e := os.ReadFile(dest)
	must(e)
	if !bytes.Equal(got, payload) {
		t.Fatal("upload mismatch")
	}
	receipt, ok, e := transfer.GetReceipt(server, "joint-transfer", "")
	must(e)
	if !ok || receipt.Status != "completed" || receipt.VerifiedBytes != int64(len(payload)) {
		t.Fatal(receipt)
	}
	t.Logf("proxy stopped mid-upload, %d bytes committed, SHA-256 %s", receipt.VerifiedBytes, receipt.SHA256)
	cli("S1", server, "client", "revoke", tcpID)
	if c, err := nrp.DialTCP(t.Context(), cn, addr, target); err == nil {
		c.Close()
		t.Fatal("revoked proxy accepted")
	}
	grant("file_read")
	dst := filepath.Join(root, "回读.bin")
	cli("C1", client, "transfer", "get", "hub", "观测/星图.bin", dst)
	got, e = os.ReadFile(dst)
	must(e)
	if !bytes.Equal(got, payload) {
		t.Fatal("download mismatch")
	}
	second := batchID[:len(batchID)-1] + "1"
	waitTask(second, func(st transfer.TaskState) bool { return st.Status == "completed" })
	stop()
	register()
	paused, ok, e := transfer.GetTask(client, batchID)
	must(e)
	if !ok || paused.Status != "paused" {
		t.Fatal("manual pause lost", paused)
	}
	cli("C1", client, "transfer", "resume", batchID)
	waitTask(batchID, func(st transfer.TaskState) bool { return st.Status == "completed" })
	data, e = os.ReadFile(filepath.Join(server, "files", "资料", "星表.txt"))
	must(e)
	if string(data) != "星表" {
		t.Fatal("directory upload")
	}
	t.Log("queue waited for file_write and preserved manual pause across restart")

}
