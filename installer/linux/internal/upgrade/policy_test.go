package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const policyFixture = `{"example":"private-policy"}`

func TestPolicyHandoff(t *testing.T) {
	for _, scenario := range []string{"success", "restore fails", "stop denied", "missing copy", "bad hash", "not needed"} {
		t.Run(scenario, func(t *testing.T) {
			o := existing(t)
			op, node := live(t, o)
			bin := filepath.Join(o.Dir, "norain3")
			var policy string
			var restores []string
			if scenario == "stop denied" {
				op.stop = func(launch) error { return errors.New("stop denied") }
			}
			op.probePolicy = func(tool string, pid int, args ...string) (health, error) {
				h, err := op.probe(tool, pid)
				if policy == "" {
					if len(args) != 2 || args[0] != "-save-policy" || pid != 41 {
						t.Fatalf("unexpected save %v", args)
					}
					policy = args[1]
					stage := filepath.Dir(policy)
					if !filepath.IsAbs(policy) || filepath.Base(policy) != "proxy-policy.json" || filepath.Dir(stage) != o.Dir || !strings.HasPrefix(filepath.Base(stage), ".install-") {
						t.Fatalf("bad stage %q", policy)
					}
					if _, e := os.Lstat(policy); !os.IsNotExist(e) {
						t.Fatal("policy path was not new")
					}
					if scenario == "not needed" {
						return h, err
					}
					if scenario != "missing copy" {
						put(t, policy, policyFixture)
					}
					h.PolicySHA256 = sum(policyFixture)
					if scenario == "bad hash" {
						h.PolicySHA256 = sum("other")
					}
					return h, err
				}
				if !slices.Equal(args, []string{"-restore-policy", policy, "-policy-sha256", sum(policyFixture)}) {
					t.Fatalf("wrong restore %v", args)
				}
				journalData, e := os.ReadFile(filepath.Join(filepath.Dir(policy), "journal.json"))
				if e != nil || !strings.Contains(string(journalData), sum(policyFixture)) || strings.Contains(string(journalData), "private-policy") {
					t.Fatal("journal missing digest or contains raw policy")
				}
				assertContents(t, policy, policyFixture)
				b, _ := os.ReadFile(bin)
				restores = append(restores, string(b))
				if string(b) != "old" && scenario == "restore fails" {
					return h, errors.New("candidate failed")
				}
				return h, err
			}
			err := o.transaction(archive(t, "norain3"), quiet, op)
			if (err == nil) != (scenario == "success" || scenario == "not needed") || policy == "" || *node == nil {
				t.Fatalf("unexpected outcome %v", err)
			}
			want := map[string][]string{"success": {"new norain3"}, "restore fails": {"new norain3", "old"}, "stop denied": {"old"}}[scenario]
			if !slices.Equal(restores, want) {
				t.Fatalf("restored %v, want %v", restores, want)
			}
			if (scenario == "missing copy" || scenario == "bad hash") && (*node).PID != 41 {
				t.Fatal("stopped original without a valid policy")
			}
			if _, e := os.Stat(policy); !os.IsNotExist(e) {
				t.Fatal("policy residue after completed transaction")
			}
		})
	}
}

func TestRecoverProxyPolicy(t *testing.T) {
	for _, phase := range []string{"stopping", "locked", "restarting"} {
		t.Run(phase, func(t *testing.T) {
			o := existing(t)
			op, node := live(t, o)
			before, _ := op.probe("", (*node).PID)
			stage, err := os.MkdirTemp(o.Dir, ".install-*")
			if err != nil {
				t.Fatal(err)
			}
			before.PolicySHA256 = sum(policyFixture)
			j := journal{Dir: o.Dir, Home: o.Home, Profile: o.Profile, Existing: true, Launch: *node, Before: before, OldCore: sum("old"), stage: stage}
			put(t, j.policyPath(), policyFixture)
			if err = j.save(phase); err != nil {
				t.Fatal(err)
			}
			if phase == "locked" {
				*node = nil
			}
			if phase == "restarting" {
				(*node).PID++
			}
			restores := 0
			identified := false
			cleanups := 0
			op.identity = func(tool string, h health) error {
				identified = true
				return nil
			}
			denied := errors.New("injected cleanup failure")
			op.cleanupPolicy = func(tool, path, hash string) error {
				cleanups++
				if !identified || *node != nil || path != j.policyPath() || hash != sum(policyFixture) || filepath.Dir(filepath.Dir(tool)) != stage {
					t.Fatal("unsafe cleanup")
				}
				if _, e := os.Lstat(filepath.Join(o.Profile, "write.lock")); e != nil {
					t.Fatal("cleanup without lock")
				}
				if cleanups == 1 {
					return denied
				}
				return nil
			}
			op.probePolicy = func(tool string, pid int, args ...string) (health, error) {
				restores++
				if !slices.Equal(args, []string{"-restore-policy", j.policyPath(), "-policy-sha256", sum(policyFixture)}) {
					t.Fatalf("wrong restore %v", args)
				}
				return op.probe(tool, pid)
			}
			o.Recover = true
			if phase == "locked" {
				if err = o.transaction(archive(t, "norain3"), quiet, op); !errors.Is(err, denied) || *node != nil || restores != 0 {
					t.Fatalf("unsafe restart after failed cleanup: %v", err)
				}
				assertContents(t, j.policyPath(), policyFixture)
				identified = false
			}
			if err = o.transaction(archive(t, "norain3"), quiet, op); err != nil || restores != 1 {
				t.Fatalf("restores %d error %v", restores, err)
			}
			if phase == "locked" && cleanups != 2 || phase != "locked" && cleanups != 0 {
				t.Fatal("unexpected cleanup count", cleanups)
			}
		})
	}
}
