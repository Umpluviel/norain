package desktop

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"norain.local/norain/internal/nrp"
)

func TestDesktopTkControls(t *testing.T) {
	exe := os.Getenv("NORAIN_TEST_WISH")
	if exe == "" {
		t.Skip("requires NORAIN_TEST_WISH and isolated graphical session")
	}
	if !filepath.IsAbs(exe) {
		t.Fatal("expected absolute Tk interpreter path")
	}
	root := lab(t)
	f := initial(filepath.Join(root, "C1"), "")
	f.Locator = serve(t, root, "S1", nrp.ServiceOptions{})
	script := string(tkScript)
	if runtime.GOOS == "windows" {
		script = strings.ReplaceAll(script, "wm deiconify .", "wm withdraw .")
	}
	script += "\n" + `
proc bgerror {msg} {puts stderr "Tk callback failed: $msg";exit 5}
set stage 0
proc exercise {} {
 global stage busy node notice owned summary forward
 if {!$busy} {
  puts stderr "tk stage=$stage busy=$busy owned=$owned mapped=[winfo ismapped .] node=$node forward=$forward mode=[.traffic.mode current]"
  switch -- $stage {
   0 {
    if {$owned || ![string match "*未启动*" $node]} {puts stderr "initial: $node";exit 6}
    .left.connect invoke
    .left.connect invoke
   }
   1 {
    if {!$owned || ![string match "*S1*" $node]} {puts stderr "connect: $node $notice";exit 7}
    .traffic.mode current 2
    event generate .traffic.mode <<ComboboxSelected>>
   }
   2 {
    if {[string match "*客户端*" $summary] || ![string match "*出口*" $summary]} {puts stderr "mode: $summary"; exit 8}
    .traffic.mode current 0
    event generate .traffic.mode <<ComboboxSelected>>
   }
   3 {
    if {![string match "*客户端*" $summary]} {exit 9}
    set ::listen 0
    set ::allow 127.0.0.1:19990
    .right.protocol current 1
    .right.plan invoke
   }
   4 {
    if {![string match "*校验通过*QUIC*" $notice]} {puts stderr "plan: $notice";exit 10}
    .right.proxy invoke
   }
   5 {
    if {![string match "*运行中*" $forward]} {puts stderr "proxy: $notice";exit 11}
    .left.disconnect invoke
   }
   6 {
    if {$owned || ![string match "*未启动*" $node]} {puts stderr "stop: $node $notice";exit 12}
    quit
    return
   }
  }
  incr stage
 }
 after 100 exercise
}
after 30000 {puts stderr "Tk timeout at stage $stage"; exit 13}
after 50 exercise
`
	if err := runTk(exe, []byte(script), f); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(preference(f.Home)); err != nil {
		t.Fatal("Tk mode action did not execute", err)
	}
	if _, err := os.Stat(filepath.Join(f.Home, "runtime.json")); !os.IsNotExist(err) {
		t.Fatal("Tk orphaned node")
	}
}
