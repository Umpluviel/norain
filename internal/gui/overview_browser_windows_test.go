//go:build windows && !nogui && norain_browser_test

package gui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// This optional browser check exercises the embedded page with deterministic
// fixtures. TestOverviewStreamPreservesLegacy separately exercises real SSE.
func TestOverviewDOM(t *testing.T) {
	edge := filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe")
	if _, err := os.Stat(edge); err != nil {
		t.Fatal("Microsoft Edge unavailable")
	}
	const fixture = `<script>
window.fetch=async url=>({json:async()=>({result:{role:"C",version:"test",os:"windows",arch:"amd64",fingerprint:"private-value",mtls:true}})});
window.EventSource=class {
  constructor(){
    queueMicrotask(()=>{
      this.onmessage({data:JSON.stringify({at:new Date(),monitor:{
        accounting:{client:{state:"available",bytes_sent:3708,bytes_received:5370},exit:{state:"available",bytes_in:3684,bytes_out:5370}},
        nrp:{state:"running",isolated:false,device_alias:"abcdef123456"},
        proxy:{state:"stopped"},
        forward:{state:"running",active:1,bytes_sent:26,bytes_received:31,denied:2,errors:1,last_error:"TIMEOUT",paths:[{device_alias:"abcdef000001",path:"nrp",transport:"quic",active:1,bytes_sent:26,bytes_received:31},{path:"nrp",transport:"tcp"},{path:"nrp"}]},
        tcp_exit:{state:"running",quic_enabled:true,transports:[{transport:"quic",active:1,bytes_sent:31,bytes_received:26}],paths:[{device_alias:"abcdef000002",path:"direct",active:0,authorized:false},{device_alias:"abcdef000003",path:"direct",active:1,authorized:true}]}
      }})});
      const mode=document.getElementById('trafficMode'),client=document.getElementById('clientAccounting'),out=document.getElementById('exitAccounting');
      function choose(value){mode.value=value; mode.dispatchEvent(new Event('change'));return localStorage.getItem('norain.traffic.mode.v1')===value;}
      let valid=mode.value==='both'&&!client.hidden&&!out.hidden&&client.textContent.includes('3,708 B')&&out.textContent.includes('3,684 B');
      valid=valid&&choose('client')&&!client.hidden&&out.hidden&&client.textContent.includes('5,370 B');
      valid=valid&&choose('exit')&&client.hidden&&!out.hidden&&out.textContent.includes('3,684 B');
      valid=valid&&choose('both')&&!client.hidden&&!out.hidden&&client.textContent.includes('3,708 B');
      const live=document.getElementById('tab-overview').cloneNode(true);
      this.onerror();
      if(valid&&client.textContent.includes('不可用')&&out.textContent.includes('不可用')&&!out.textContent.includes('3,684 B'))live.dataset.modes='passed';
      document.body.prepend(live);
    });
  }
  close(){}
};
</script>`
	page := strings.Replace(pageHTML, "<script>", fixture+"<script>", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(page))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	profile := t.TempDir()
	command := exec.CommandContext(ctx, edge, "--headless", "--user-data-dir="+profile, "--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-gpu", "--disable-quic", "--no-first-run", "--no-default-browser-check", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--timeout=4000", "--dump-dom", srv.URL)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	// Background browser helpers can inherit stdout. A file keeps their
	// shutdown independent of the parent process's completion.
	out, err := os.CreateTemp(t.TempDir(), "render-*.html")
	if err != nil {
		t.Fatal(err)
	}
	command.Stdout = out
	err = command.Run()
	out.Close()
	if err != nil {
		t.Fatalf("headless Edge: %v", err)
	}
	html, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	// Edge's profile may remain locked briefly after --dump-dom returns.

	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); {
		if os.RemoveAll(profile) == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	dom, _, _ := strings.Cut(string(html), "<script>")
	if strings.Contains(dom, "private-value") {
		t.Fatal("raw security data shown")
	}
	for _, item := range []string{`data-modes="passed"`, `data-state="running">运行中`, "未运行", "abcdef123456", "<td>NRP 出口 · QUIC</td>", "<td>NRP 出口 · TCP</td>", "<td>NRP 出口 · 承载未知</td>", "QUIC 1 个会话，发送 31 B，接收 26 B", "<td>26 B</td>", "<td>31 B</td>", "<td>已授权</td>", "<td>无有效授权</td>", "上次异常为连接超时", "推送中断，正在重连", "尚无可核对的路径或授权记录", `data-state="unknown">未知`} {
		if !strings.Contains(dom, item) {
			t.Errorf("missing rendered value %q", item)
		}
	}
}
