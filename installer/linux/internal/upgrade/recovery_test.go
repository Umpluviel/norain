package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func live(t *testing.T, o Options) (operations, **launch) {
	t.Helper()
	node := &launch{PID: 41, Start: "2048", Cwd: o.Dir, Args: []string{"-loopback", "-family", "4"}}
	op := operations{
		check:    ok,
		identity: func(string, health) error { return nil },
		snapshot: func(bin, profile, out string) error { return os.Mkdir(out, 0700) },
		running:  func() (*launch, error) { return node, nil },
		probe: func(bin string, pid int) (health, error) {
			if node == nil || pid != node.PID {
				t.Fatal("wrong PID")
			}
			return health{Device: "test", Owner: "owner", Version: 2, IP: "10.66.0.2", PID: pid, Jobs: 2, Peers: 1, Exit: true}, nil
		},
		stop: func(l launch) error {
			if node == nil || l.PID != node.PID {
				t.Fatal("stopped wrong instance")
			}
			node = nil
			return nil
		},
		start: func(l launch) error {
			if node != nil || strings.Join(l.Args, " ") != "-loopback -family 4" {
				t.Fatal("duplicate or wrong launch")
			}
			if _, err := os.Stat(filepath.Join(o.Profile, "write.lock")); !os.IsNotExist(err) {
				t.Fatal("write lock still present")
			}
			l.PID++
			node = &l
			return nil
		},
	}
	return op, &node
}

func TestProviderRevokedDuringHandoff(t *testing.T) {
	before := health{Device: "machine", Owner: "owner", IP: "10.66.0.1", Version: 3, Provider: true}
	after := before
	after.Provider = false
	if _, err := before.compare(after); err == nil {
		t.Fatal("accepted lost service without a membership change")
	}
	after.Version++
	if _, err := before.compare(after); err != nil {
		t.Fatal("new roster withdrawing the last grant must not trigger rollback", err)
	}
	if _, err := after.compare(before); err == nil {
		t.Fatal("accepted older permissions")
	}
}

func TestRunningUpgrade(t *testing.T) {
	for _, scenario := range []string{"success", "health", "identity", "insufficient tasks", "provider lost", "changed tun", "pending", "startup", "shutdown", "snapshot", "external conflict", "preserve new roster"} {
		t.Run(scenario, func(t *testing.T) {
			o := existing(t)
			data := archive(t, "norain3", "docs/guide.md")
			bin := filepath.Join(o.Dir, "norain3")
			op, node := live(t, o)
			if scenario == "shutdown" {
				op.stop = func(launch) error { return errors.New("stop denied") }
			}
			if scenario == "startup" {
				start := op.start
				op.start = func(l launch) error {
					b, _ := os.ReadFile(bin)
					if string(b) != "old" {
						return errors.New("failed to start")
					}
					return start(l)
				}
			}
			if scenario == "snapshot" {
				op.snapshot = func(string, string, string) error { return errors.New("no space") }
			}
			if scenario == "external conflict" {
				o.Shortcut = true
				put(t, filepath.Join(o.Home, ".local/share/applications/norain3.desktop"), "foreign")
			}
			probe := op.probe
			op.probe = func(tool string, pid int) (health, error) {
				h, err := probe(tool, pid)
				b, _ := os.ReadFile(bin)
				if string(b) != "old" {
					switch scenario {
					case "health":
						return h, errors.New("unhealthy")
					case "identity":
						h.Device = "wrong"
					case "insufficient tasks":
						h.Jobs = 1
					case "provider lost":
						h.Provider = true
					case "changed tun":
						h.System = true
					case "pending":
						h.Peers = 0
						h.Exit = false
					case "preserve new roster":
						put(t, filepath.Join(o.Profile, "network.nri"), "revoked")
						return h, errors.New("failed after receiving a later roster")
					}
				}
				return h, err
			}
			var outcome string
			err := o.transaction(data, func(i int, s string) {
				if i == 100 {
					outcome = s
				}
			}, op)
			success := scenario == "success" || scenario == "pending"
			if (err == nil) != success {
				t.Fatalf("unexpected result %v", err)
			}
			if *node == nil {
				t.Fatal("original service not running")
			}
			if _, err = o.afterInstall(); err != nil {
				t.Fatal(err)
			}
			want := "old"
			if success {
				want = "new norain3"
			}
			assertContents(t, bin, want)
			if scenario == "pending" && !strings.Contains(outcome, "待验证") {
				t.Fatal(outcome)
			}
			if scenario == "preserve new roster" {
				assertContents(t, filepath.Join(o.Profile, "network.nri"), "revoked")
			}
			if scenario == "external conflict" {
				assertContents(t, filepath.Join(o.Home, ".local/share/applications/norain3.desktop"), "foreign")
			}
		})
	}
}

func TestRecoverInterruptedSwitch(t *testing.T) {
	o := existing(t)
	old := filepath.Join(o.Dir, "norain3")
	previous, err := digest(old)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := os.MkdirTemp(o.Dir, ".install-*")
	if err != nil {
		t.Fatal(err)
	}
	op, node := live(t, o)
	before, _ := op.probe("", (*node).PID)
	j := journal{Dir: o.Dir, Home: o.Home, Profile: o.Profile, Existing: true, Launch: *node, Before: before, OldCore: previous, stage: stage}
	*node = nil
	core, err := j.acquire()
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(stage, "norain3"), "new")
	if err = j.switchFiles([]string{"norain3"}); err != nil {
		t.Fatal(err)
	}
	if err = core.Close(); err != nil {
		t.Fatal(err)
	}
	// Only the kernel lock goes away on power loss. The old write.lock remains.
	o.Recover = true
	if err = o.transaction(archive(t, "norain3"), quiet, op); err != nil {
		t.Fatal(err)
	}
	if *node == nil {
		t.Fatal("recovery did not restart old node")
	}
	assertContents(t, old, "old")
	if _, err = o.afterInstall(); err != nil {
		t.Fatal(err)
	}
	if err = o.transaction(archive(t, "norain3"), quiet, op); err == nil {
		t.Fatal("recovery performed a second upgrade")
	}
	assertContents(t, old, "old")
}

func TestServiceStopBeforeRollback(t *testing.T) {
	o := existing(t)
	op, node := live(t, o)
	(*node).Service = "user"
	(*node).Start += ":" + strings.Repeat("a", 64)
	bin := filepath.Join(o.Dir, "norain3")
	paused := false
	op.pause = func(l launch) error {
		if paused || *node != nil || l.Service != "user" {
			t.Fatal("wrong service paused")
		}
		assertContents(t, bin, "new norain3")
		paused = true
		return nil
	}
	start := op.start
	op.start = func(l launch) error {
		b, _ := os.ReadFile(bin)
		if string(b) != "old" {
			return errors.New("auto-restart pending")
		}
		if !paused {
			t.Fatal("restored files before cancelling queued restart")
		}
		return start(l)
	}
	if err := o.transaction(archive(t, "norain3"), quiet, op); err == nil || !paused || *node == nil || (*node).Service != "user" {
		t.Fatalf("failed to restore service: %v", err)
	}
	assertContents(t, bin, "old")
}

func TestServicePreflightBeforeStop(t *testing.T) {
	o := existing(t)
	op, node := live(t, o)
	busy := errors.New("another manager is restarting this installation")
	op.preflight = func(active *launch) error {
		if active != *node {
			t.Fatal("wrong active instance")
		}
		return busy
	}
	op.stop = func(launch) error { t.Fatal("stopped active process"); return nil }
	if err := o.transaction(archive(t, "norain3"), quiet, op); !errors.Is(err, busy) {
		t.Fatal(err)
	}
	assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
}

func TestRecoveryRestartedBeforeSecondInterruption(t *testing.T) {
	o := existing(t)
	op, node := live(t, o)
	before, _ := op.probe("", (*node).PID)
	stage, err := os.MkdirTemp(o.Dir, ".install-*")
	if err != nil {
		t.Fatal(err)
	}
	j := journal{Dir: o.Dir, Home: o.Home, Profile: o.Profile, Existing: true, Launch: *node, Before: before, OldCore: sum("old"), stage: stage}
	if err = j.save("restarting"); err != nil {
		t.Fatal(err)
	}
	(*node).PID++
	op.stop = func(launch) error { t.Fatal("killed restored process"); return nil }
	o.Recover = true
	if err = o.transaction(archive(t, "norain3"), quiet, op); err != nil {
		t.Fatal(err)
	}
	if *node == nil || (*node).PID != 42 {
		t.Fatal("did not preserve restored process")
	}
	if _, err = os.Lstat(stage); !os.IsNotExist(err) {
		t.Fatal("recovery directory not cleaned")
	}
}

func TestRefuseForeignJournalAndLock(t *testing.T) {
	o := existing(t)
	stage, err := os.MkdirTemp(o.Dir, ".install-*")
	if err != nil {
		t.Fatal(err)
	}
	j := journal{Dir: o.Dir, Home: o.Home, Profile: o.Profile, Existing: true, stage: stage,
		Files: []edit{{Name: "../other", New: sum("bad")}},
	}
	if err = j.save("switching"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Resolve(o.Dir, ""); err == nil {
		t.Fatal("accepted arbitrary undo path")
	}
	token, lock := j.lockFiles()
	put(t, token, "")
	put(t, lock, "another writer")
	if err = j.removeOwnLock(); err != nil {
		t.Fatal(err)
	}
	assertContents(t, lock, "another writer")
}
