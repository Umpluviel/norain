package upgrade

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Synthetic /proc only. No live control port, process, signals or systemd calls.
func TestInspectLegacyProcess(t *testing.T) {
	o := existing(t)
	root := t.TempDir()
	dir := filepath.Join(root, "42")
	uid := os.Geteuid()
	put(t, filepath.Join(dir, "status"), fmt.Sprintf("Name:\tnorain3\nUid:\t%d\t%d\t%d\t%d\n", uid, uid, uid, uid))
	put(t, filepath.Join(dir, "stat"), "42 (name ) with spaces) S"+strings.Repeat(" 0", 18)+" 100 0\n")
	put(t, filepath.Join(dir, "cgroup"), "0::/user.slice/session-1.scope\n")
	put(t, filepath.Join(dir, "cmdline"), "norain3\x00up\x00-loopback\x00-family\x004\x00")
	put(t, filepath.Join(root, "net/tcp"), fmt.Sprintf("0: 0100007F:1234 00000000:0000 0A 0:0 0:0 0 %d 0 111 1\n", uid))
	key := filepath.Join(o.Profile, "control.key")
	put(t, key, `{"Addr":"127.0.0.1:4660"}`)
	if err := os.Symlink(filepath.Join(o.Dir, "norain3"), filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(o.Home, filepath.Join(dir, "cwd")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "fd"), 0700); err != nil {
		t.Fatal(err)
	}
	assertRefused := func() {
		t.Helper()
		if p, err := o.inspectProcesses(root); err == nil || p != nil {
			t.Fatalf("unexpected acceptance %v %v", p, err)
		}
	}
	assertRefused() // matching binary without matching descriptor
	if err := os.Symlink("socket:[111]", filepath.Join(dir, "fd/7")); err != nil {
		t.Fatal(err)
	}
	assertOK := func() {
		t.Helper()
		p, err := o.inspectProcesses(root)
		if err != nil || p == nil || p.PID != 42 || p.Start != "100" || p.Service != "" || p.Cwd != o.Home || !slices.Equal(p.Args, []string{"-loopback", "-family", "4"}) {
			t.Fatalf("bad process %v %v", p, err)
		}
	}
	assertOK()
	put(t, key, `{"Addr":"127.0.0.1:4660","PID":43}`)
	assertRefused()
	put(t, key, `{"Addr":"127.0.0.1:4660","PID":42}`)
	put(t, filepath.Join(dir, "cmdline"), "norain3\x00-dir\x00"+o.Profile+"\x00up\x00-loopback\x00-family\x004\x00")
	assertOK()
	put(t, filepath.Join(dir, "cmdline"), "norain3\x00-dir=/other\x00up\x00")
	assertRefused()
	put(t, filepath.Join(dir, "cmdline"), "norain3\x00-network\x00default\x00up\x00-loopback\x00-family\x004\x00")
	assertOK()
	put(t, filepath.Join(dir, "cmdline"), "norain3\x00-network\x00other\x00up\x00")
	assertRefused()
	put(t, filepath.Join(dir, "cmdline"), "norain3\x00-other-global-option\x00up\x00")
	assertRefused()
	put(t, filepath.Join(dir, "cmdline"), "norain3\x00up\x00")
	put(t, filepath.Join(dir, "status"), "Name:\tnorain3\nUid:\t1\t2\t3\t4\n")
	assertRefused()
	if err := os.Remove(filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	assertRefused() // reused port
	put(t, filepath.Join(root, "net/tcp"), "")
	if p, err := o.inspectProcesses(root); err != nil || p != nil {
		t.Fatalf("stale control file: %v %v", p, err)
	}
}

func TestUnitIsolation(t *testing.T) {
	root := t.TempDir()
	for cgroup, want := range map[string]string{
		"0::/system.slice/norain3.service": "system",
		fmt.Sprintf("0::/user.slice/user-%d.slice/user@%d.service/app.slice/norain3.service", os.Geteuid(), os.Geteuid()): "user",
		"0::/system.slice/other.service":        "refuse",
		"0::/system.slice/other.service/worker": "refuse",
		"0::/user.slice/session-9.scope":        "",
		"0::/":                                  "",
	} {
		put(t, filepath.Join(root, "cgroup"), cgroup+"\n")
		scope, err := serviceScope(root)
		if (err != nil) != (want == "refuse") || err == nil && scope != want {
			t.Errorf("%q got %q %v", cgroup, scope, err)
		}
	}
	l := launch{PID: 10, Start: "124", Args: []string{"-loopback", "-family", "4", "-listen", "127.0.0.1:40660"}}
	if err := l.validate(); err != nil {
		t.Fatal(err)
	}
	l.Cwd = "relative"
	if l.validate() == nil {
		t.Fatal("allowed relative cwd")
	}
	l.Cwd = "/"
	l.Args = []string{"-dir", "/other"}
	if l.validate() == nil {
		t.Fatal("allowed profile override")
	}
	l.Args = nil
	l.Service = "another.service"
	if l.validate() == nil {
		t.Fatal("allowed arbitrary unit")
	}
}

func TestQueuedServicePreflight(t *testing.T) {
	o := Options{Dir: "/tmp/old install"}
	idle := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nNeedDaemonReload=no\nExecStart={ path=/tmp/old install/norain3 ; argv[]=/tmp/old install/norain3 up ; ignore_errors=no }\n"
	restarting := strings.NewReplacer("inactive", "activating", "dead", "auto-restart").Replace(idle)
	for _, description := range []string{
		idle, "LoadState=not-found\n",
		strings.NewReplacer("inactive", "failed", "dead", "failed").Replace(idle),
		strings.ReplaceAll(restarting, "old install", "other install"),
	} {
		if err := o.checkIdleUnit(description); err != nil {
			t.Fatalf("blocked idle or unrelated service: %v", err)
		}
	}
	for _, description := range []string{
		restarting,
		strings.Replace(idle, "MainPID=0", "MainPID=50", 1),
		strings.Replace(idle, "NeedDaemonReload=no", "NeedDaemonReload=yes", 1),
		idle + "ActiveState=active\n",
	} {
		if err := o.checkIdleUnit(description); err == nil {
			t.Fatalf("accepted unsafe service %q", description)
		}
	}
}

func TestExecutablePermissionPreflight(t *testing.T) {
	o := existing(t)
	bin := filepath.Join(o.Dir, "norain3")
	if err := trustedExecutable(bin); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0600, 0775, 0702} {
		if err := os.Chmod(bin, mode); err != nil {
			t.Fatal(err)
		}
		op, node := live(t, o)
		if err := o.transaction(archive(t, "norain3"), quiet, op); err == nil || *node == nil || (*node).PID != 41 {
			t.Fatalf("unsafe handoff mode %o: %v", mode, err)
		}
		assertContents(t, bin, "old")
	}
}

func TestServiceIdentity(t *testing.T) {
	o := Options{Dir: "/tmp/old install"}
	raw := "LoadState=loaded\nMainPID=48\nUser=owner\nFragmentPath=/tmp/norain3.service\nNeedDaemonReload=no\nExecStart={ path=/tmp/old install/norain3 ; argv[]=/tmp/old install/norain3 up -loopback ; ignore_errors=no ; start_time=then ; pid=48 }\n"
	start, err := o.verifyUnit(raw, 48)
	if err != nil {
		t.Fatal(err)
	}
	stopped := strings.NewReplacer("MainPID=48", "MainPID=0", "pid=48", "pid=0", "then", "now").Replace(raw)
	if same, err := o.verifyUnit(stopped, 0); err != nil || same != start {
		t.Fatal("service start metadata should not affect identity")
	}
	for from, to := range map[string]string{
		"MainPID=0": "MainPID=7", "User=owner": "User=another", "-loopback": "-tun",
		"NeedDaemonReload=no": "NeedDaemonReload=yes", "LoadState=loaded": "LoadState=masked",
		"path=/tmp": "path=/other", "/tmp/norain3.service": "/tmp/other.service",
	} {
		got, err := o.verifyUnit(strings.Replace(stopped, from, to, 1), 0)
		if err == nil && got == start {
			t.Errorf("accepted unit change %s -> %s", from, to)
		}
	}
}
