//go:build linux || windows

// Package rolling exercises released binaries and a candidate together without
// an installer, TUN, host proxy, or external network. Only disposable profiles
// created in this test are ever passed to a CLI, including for shutdown.
//
// Run from the repository root with absolute paths in NORAIN_ROLLING_300 and
// NORAIN_ROLLING_301 (platform ZIPs) and NORAIN_ROLLING_CANDIDATE (executable).
// go test -v -count=1 -timeout=8m ./tests/rolling
package rolling

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
)

type peer struct {
	Name, Path                                 string
	Control                                    bool
	Negotiation, ProgramVersion, ControlSource string
	ProtocolVersion                            int
	Capabilities                               []string
}

type state struct {
	IP           string
	Version      int
	Peers        []peer
	Allow        []string
	WholeNetwork bool
	Exits        []struct{ Device, State string }
}

type job struct {
	ID                  string
	State               string
	Error               string
	Done, Offset, Total int64
}

type node struct {
	t                      *testing.T
	name, dir, ip, exe, id string
	stopCLI                string
	proc                   *exec.Cmd
	stderr                 bytes.Buffer
	waited                 chan struct{}
	listen                 string
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func digest(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	check(t, err)
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	check(t, err)
	return fmt.Sprintf("%x", h.Sum(nil))
}

func binaries(t *testing.T, base string) (string, string, string) {
	paths := []string{os.Getenv("NORAIN_ROLLING_300"), os.Getenv("NORAIN_ROLLING_301"), os.Getenv("NORAIN_ROLLING_CANDIDATE")}
	if paths[0] == "" && paths[1] == "" && paths[2] == "" {
		t.Skip("set NORAIN_ROLLING_300, NORAIN_ROLLING_301 and NORAIN_ROLLING_CANDIDATE for the cross-version test")
	}
	name := "norain3"
	hashes := []string{"732db5825c434addb0bc4bcc2435f847af2e81522821fdab74f7fdf43a0ce376", "163524114538872d8468a59077743a45578a35505df7b5205fb3907435c9bdd7"}
	if runtime.GOOS == "windows" {
		name += ".exe"
		hashes = []string{"71002d0f06aa4c6be94c45ff493ca1b649b721c10b89133b5bfa3e8f7085052e", "2e7c878bee96749a5fe9d694a47f24736e65115e3cbab8ba724f10ef19688ad9"}
	} else if runtime.GOOS != "linux" {
		t.Fatal("Windows and Linux amd64 only")
	}
	for i, original := range paths {
		if !filepath.IsAbs(original) {
			t.Fatal("absolute paths to the two baseline ZIPs and a trusted candidate executable required")
		}
		var src io.ReadCloser
		var err error
		if i < 2 {
			if digest(t, original) != hashes[i] {
				t.Fatalf("wrong archive hash for 3.0.%d", i)
			}
			z, err := zip.OpenReader(original)
			check(t, err)
			defer z.Close()
			src, err = z.Open(name)
			check(t, err)
		} else {
			src, err = os.Open(original)
			check(t, err)
		}
		paths[i] = filepath.Join(base, fmt.Sprintf("%d-%s", i, name))
		dst, err := os.OpenFile(paths[i], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
		check(t, err)
		_, err = io.Copy(dst, src)
		check(t, dst.Close())
		check(t, src.Close())
		check(t, err)
		v := (&node{t: t, dir: base, exe: paths[i]}).cli("version")
		if i < 2 && v != fmt.Sprintf("Norain 3.0.%d", i) {
			t.Fatalf("unexpected baseline version %s", v)
		}
		t.Logf("CLI %s SHA256 %s", v, digest(t, paths[i]))
	}
	return paths[0], paths[1], paths[2]
}

func (n *node) path(s string) string { return filepath.Join(n.dir, s) }

func (n *node) run(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(n.t.Context(), 24*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.exe, append([]string{"-dir", n.dir}, args...)...)
	cmd.Dir = filepath.Dir(n.dir)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (n *node) cli(args ...string) string {
	n.t.Helper()
	out, err := n.run(args...)
	if err != nil {
		select {
		case <-n.waited:
			n.t.Fatalf("%s %s: %v %.400s, core exited: %.800s", n.name, args[0], err, out, n.stderr.String())
		default:
		}
		n.t.Fatalf("%s %s: %v %.400s", n.name, args[0], err, out)
	}
	return out
}

func (n *node) reject(reason string, args ...string) {
	n.t.Helper()
	out, err := n.run(args...)
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 1 || !strings.Contains(out, reason) {
		n.t.Fatalf("expected CLI rejection for %s %s, got %v %.400s", n.name, args[0], err, out)
	}
}

func (n *node) until(label string, test func() bool) {
	n.t.Helper()
	for deadline := time.Now().Add(35 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		select {
		case <-n.waited:
			n.t.Fatalf("%s stopped during %s: %.400s", n.name, label, n.stderr.String())
		default:
		}
		if test() {
			return
		}
	}
	n.t.Fatalf("%s timeout: %s, state=%+v", n.name, label, n.status())
}

func (n *node) start() {
	n.t.Helper()
	if n.proc != nil {
		n.t.Fatal("already running")
	}
	n.stderr.Reset()
	args := []string{"-dir", n.dir, "up", "-loopback", "-family", "4"}
	if n.listen != "" {
		args = append(args, "-listen", n.listen)
	}
	cmd := exec.CommandContext(n.t.Context(), n.exe, args...)
	cmd.Dir = n.dir
	cmd.Stderr = &n.stderr
	check(n.t, cmd.Start())
	n.proc = cmd
	done := make(chan struct{})
	n.waited = done
	go func() { _ = cmd.Wait(); close(done) }()
	n.until("new status", func() bool { return n.status().IP == n.ip })
	if n.cli("network", "id") != n.id {
		n.t.Fatalf("%s identity changed", n.name)
	}
}

func (n *node) stop() {
	n.t.Helper()
	// Exercise the upgrade controller against both old and new cores. The
	// 3.0.0/1 CLI itself reopens control.key while its old core deletes it,
	// which can block deletion on Windows even when the process exits cleanly.
	stop := node{t: n.t, name: n.name, dir: n.dir, exe: n.stopCLI}
	output, err := stop.run("upgrade", "stop", "-pid", fmt.Sprint(n.proc.Process.Pid))
	if err != nil {
		_, statErr := os.Stat(n.path("control.key"))
		select {
		case <-n.waited:
			n.t.Fatalf("%s stop: %v %.400s, core exit %d, control.key stat=%v, stderr=%.400s", n.name, err, output, n.proc.ProcessState.ExitCode(), statErr, n.stderr.String())
		default:
			n.t.Fatalf("%s stop: %v %.400s, core still running, control.key stat=%v", n.name, err, output, statErr)
		}
	}
	select {
	case <-n.waited:
		if !n.proc.ProcessState.Success() {
			n.t.Fatalf("%s shutdown: %.400s", n.name, n.stderr.String())
		}
	case <-time.After(10 * time.Second):
		n.t.Fatalf("%s failed to terminate", n.name)
	}
	n.proc = nil
	if _, err := os.Stat(n.path("control.key")); !os.IsNotExist(err) {
		n.t.Fatalf("%s control file retained", n.name)
	}
}

func (n *node) status() state {
	// The released writers cannot atomically replace a file held by a
	// Windows reader. Never observe status or transfer files in a hot loop.
	b, err := n.run("proxy", "list")
	var s state
	if err != nil || json.Unmarshal([]byte(b), &s) != nil {
		return state{}
	}
	return s
}

func (n *node) agreement(other *node, legacy, discovered bool) {
	n.t.Helper()
	n.until("negotiation with "+other.name, func() bool {
		for _, p := range n.status().Peers {
			if p.Name != other.name || !p.Control || p.ProtocolVersion != 1 {
				continue
			}
			if legacy {
				return p.Negotiation == "legacy" && len(p.Capabilities) == 0
			}
			return p.Negotiation == "negotiated" && p.ProgramVersion != "" && slices.Contains(p.Capabilities, "control-endpoint-v1") && (!discovered || p.ControlSource == "discovered")
		}
		return false
	})
}

func (n *node) checkBusyStatus() {
	n.t.Helper()
	if runtime.GOOS != "windows" {
		return
	}
	// os.Open holds a Windows handle without FILE_SHARE_DELETE. Hold it over
	// more than one refresh interval, then verify the same core recovers.
	var before time.Time
	n.until("initial status cache", func() bool {
		info, err := os.Stat(n.path("status.json"))
		if err != nil {
			return false
		}
		before = info.ModTime()
		return true
	})
	f, err := os.Open(n.path("status.json"))
	check(n.t, err)
	time.Sleep(2200 * time.Millisecond)
	check(n.t, f.Close())
	n.until("status after reader contention", func() bool {
		info, err := os.Stat(n.path("status.json"))
		return err == nil && info.ModTime().After(before) && n.status().IP == n.ip
	})
	n.t.Log("PASS Windows status reader held for 2.2 s, original core continued and refreshed status")
}

func (n *node) connected(other *node, control bool) {
	n.t.Helper()
	n.until("connected to "+other.name, func() bool {
		for _, p := range n.status().Peers {
			if p.Name == other.name && (!control || p.Control) && strings.HasPrefix(p.Path, "direct/udp4") {
				return true
			}
		}
		return false
	})
}

func (n *node) proxy() state {
	var s state
	check(n.t, json.Unmarshal([]byte(n.cli("proxy", "list")), &s))
	return s
}

func (n *node) authorized(provider *node) {
	n.until("authorized exit", func() bool {
		exits := n.proxy().Exits
		return len(exits) == 1 && exits[0].Device == provider.name && exits[0].State == "ready"
	})
	s := provider.proxy()
	if s.WholeNetwork || len(s.Allow) != 1 || s.Allow[0] != n.name {
		n.t.Fatalf("incorrect exit scope: %v", s.Allow)
	}
}

func (n *node) rolling(candidate string, stopped, ready func()) {
	n.t.Helper()
	start := time.Now()
	n.stop()
	if stopped != nil {
		stopped()
	}
	n.exe = candidate
	n.cli("upgrade", "check", "-offline")
	n.start()
	ready()
	n.t.Logf("PASS %s rolling restart, same device ID and IP %s, confirmed path in %s", n.name, n.ip, time.Since(start).Round(time.Millisecond))
}

func (n *node) checkpoint(id string) job {
	var jobs []job
	check(n.t, json.Unmarshal([]byte(n.cli("file", "list")), &jobs))
	for _, j := range jobs {
		if j.ID != id {
			continue
		}
		if j.State == "failed" || j.State == "cancelled" || j.State == "rejected" {
			n.t.Fatalf("%s transfer failure %+v", n.name, j)
		}
		return j
	}
	return job{}
}

// Return a check that uses the expected hash, independent of the sender's
// scratch file which will be reused by subsequent transfers.
func send(t *testing.T, src, dst *node, size int, interrupt func(string)) func() {
	t.Helper()
	file := src.path("payload.bin")
	data := make([]byte, size)
	rand.Read(data)
	check(t, os.WriteFile(file, data, 0600))
	start := time.Now()
	id := src.cli("file", "send", "-to", dst.name, file)
	dst.until("incoming file", func() bool { return dst.checkpoint(id).State == "pending" })
	dst.cli("file", "accept", id, dst.path("inbox"))
	if interrupt != nil {
		interrupt(id)
	}
	deadline := time.Now().Add(100 * time.Second)
	last := time.Now()
	previous := ""
	for {
		for _, n := range []*node{src, dst} {
			select {
			case <-n.waited:
				t.Fatalf("%s stopped during transfer: %.800s", n.name, n.stderr.String())
			default:
			}
		}
		source, destination := src.checkpoint(id), dst.checkpoint(id)
		if source.State == "retrying" && previous != "retrying" {
			t.Logf("sender retry at %s from offset %d, %s", time.Since(start).Round(time.Millisecond), source.Offset, source.Error)
		}
		previous = source.State
		if source.State == "completed" && destination.State == "completed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("transfer timed out: %+v %+v", source, destination)
		}
		if time.Since(last) > 10*time.Second {
			t.Logf("waiting for transfer: %+v %+v", source, destination)
			last = time.Now()
		}
		time.Sleep(200 * time.Millisecond)
	}
	result := dst.path(filepath.Join("inbox", "Norain-"+id, "payload.bin"))
	sum := digest(t, result)
	if sum != digest(t, file) {
		t.Fatal("incorrect payload")
	}
	t.Logf("PASS %s -> %s %d bytes SHA256 %s in %s", src.name, dst.name, size, sum, time.Since(start).Round(time.Millisecond))
	return func() {
		t.Helper()
		if src.checkpoint(id).State != "completed" || dst.checkpoint(id).State != "completed" || digest(t, result) != sum {
			t.Fatalf("%s -> %s lost history or payload of %s after cold restart", src.name, dst.name, id)
		}
	}
}

func TestRolling(t *testing.T) {
	base := t.TempDir()
	v300, v301, candidate := binaries(t, base)
	t.Logf("platform %s/%s IPv4 loopback, candidate upgrade stop -pid for all cores, started at %s", runtime.GOOS, runtime.GOARCH, time.Now().Format(time.RFC3339))
	makeNode := func(name, exe string, index int) *node {
		n := &node{t: t, name: name, dir: filepath.Join(base, name), exe: exe, stopCLI: candidate, ip: fmt.Sprintf("10.66.0.%d", index)}
		t.Cleanup(func() {
			// The only kill fallback targets this test's own process handle.
			if n.proc != nil {
				_ = n.proc.Process.Kill()
				<-n.waited
			}
		})
		return n
	}
	owner := makeNode("Owner", v300, 1)
	seed := makeNode("Seed", v301, 2)
	exit := makeNode("Exit", v300, 3)
	guest := makeNode("Guest", v301, 4)
	late := makeNode("Late", v301, 5)
	reserve := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		check(t, err)
		t.Cleanup(func() { l.Close() })
		return l
	}
	oa, sa := reserve(), reserve()
	owner.cli("network", "create", "-name", owner.name, "-addr", oa.Addr().String())
	owner.id = owner.cli("network", "id")
	fingerprint := func(n *node) string {
		_, v, ok := strings.Cut(n.id, "id=")
		if !ok || len(v) != 64 {
			t.Fatal("missing ID")
		}
		return v
	}
	for _, n := range []*node{seed, exit, guest, late} {
		args := []string{"network", "request", "-name", n.name}
		if n == seed {
			args = append(args, "-addr", sa.Addr().String())
		}
		n.cli(args...)
		n.id = n.cli("network", "id")
		owner.cli("network", "invite", "-file", n.path(n.name+".request"), "-id", fingerprint(n))
	}
	oldInvitation := filepath.Join(base, "v5.nri")
	roster, err := os.ReadFile(owner.path("network.nri"))
	check(t, err)
	check(t, os.WriteFile(oldInvitation, roster, 0600))
	join := []string{"network", "join", "-file", oldInvitation, "-id", fingerprint(owner)}
	for _, n := range []*node{seed, exit, guest} {
		n.cli(join...)
	}
	oa.Close()
	owner.start()
	sa.Close()
	seed.start()
	exit.start()
	guest.start()
	guest.connected(seed, true)
	guest.connected(exit, false)
	exit.cli("proxy", "provide", "-allow", guest.name)
	guest.authorized(exit)
	if len(seed.proxy().Exits) != 0 {
		t.Fatal("seed inherited provider grant")
	}
	t.Log("PASS 3.0.0 owner/exit + 3.0.1 seed/guest, guest-only exit detected; no host proxy or TUN")
	owner.stop()
	late.exe = candidate
	late.cli(join...)
	late.start()
	late.connected(seed, true)
	late.connected(exit, false)
	late.agreement(seed, true, false)
	late.checkBusyStatus()
	t.Log("PASS candidate accepted pre-upgrade invitation with owner offline, connected via 3.0.1 seed using legacy negotiation")
	late.stop()
	checkPaused := send(t, exit, guest, 24<<20+13, func(id string) {
		guest.until("partial checkpoint", func() bool { return guest.checkpoint(id).Offset > 0 })
		guest.cli("file", "pause", id)
		before := guest.checkpoint(id)
		if before.State != "paused" || before.Offset <= 0 || before.Offset >= before.Total {
			t.Fatalf("invalid partial checkpoint %+v", before)
		}
		// Distinguish a user pause observed by the sender from stopping a
		// receiver during a live PUT, exercised separately below. An initial
		// pending offer also reports waiting, but its offset is zero.
		exit.until("sender observed receiver pause", func() bool {
			source := exit.checkpoint(id)
			return source.State == "waiting" && source.Offset == before.Offset && source.Done == before.Done
		})
		t.Logf("PASS 3.0.0 sender waiting on 3.0.1 receiver pause at offset %d before shutdown", before.Offset)
		guest.rolling(candidate, nil, func() { guest.connected(seed, true); guest.connected(exit, false); guest.authorized(exit) })
		if after := guest.checkpoint(id); after != before {
			t.Fatalf("checkpoint changed before resume: %+v -> %+v", before, after)
		}
		t.Logf("PASS preserved old receiver checkpoint at offset %d of %d, resuming with owner offline", before.Offset, before.Total)
		guest.cli("file", "resume", id)
	})
	guest.authorized(exit)
	checkReverse := send(t, guest, exit, 1<<20+31, nil)
	// With neither fixed endpoint available, only a fresh userspace peer is
	// expected to have no paths. Existing direct data paths can stay alive.
	seed.stop()
	late.start()
	time.Sleep(2 * time.Second)
	s := late.status()
	if s.Version != 5 || len(s.Peers) != 4 {
		t.Fatalf("missing offline state %+v", s)
	}
	for _, p := range s.Peers {
		if p.Control || p.Path != "unreachable" {
			t.Fatalf("unexpected bootstrap path %+v", p)
		}
	}
	t.Log("PASS no usable bootstrap when both known addresses offline")
	start := time.Now()
	seed.exe = candidate
	seed.cli("upgrade", "check", "-offline")
	seed.start()
	late.connected(seed, true)
	late.connected(exit, false)
	guest.connected(seed, true)
	late.agreement(seed, false, false)
	t.Logf("PASS 3.0.1 seed upgraded and restored addressless peers with owner offline in %s", time.Since(start).Round(time.Millisecond))
	if len(late.proxy().Exits) > 0 || len(seed.proxy().Exits) > 0 {
		t.Fatal("grant leaked to unauthorised members")
	}
	late.stop()
	transient := reserve()
	exit.listen = transient.Addr().String()
	transient.Close()
	// This time neither side pauses the job. Verify the old receiver actually
	// exited part way through the original file, before starting the candidate.
	checkAutomatic := send(t, guest, exit, 24<<20+67, func(id string) {
		exit.until("active receiver advances", func() bool { return exit.checkpoint(id).Offset > 0 })
		var prior job
		exit.rolling(candidate, func() {
			// No live writer can race this single read of the saved checkpoint.
			var saved map[string]job
			data, err := os.ReadFile(exit.path("transfers.json"))
			check(t, err)
			check(t, json.Unmarshal(data, &saved))
			prior = saved[id]
			if prior.State != "running" || prior.Offset <= 0 || prior.Offset >= prior.Total || prior.Done != prior.Offset {
				t.Fatalf("missing intermediate checkpoint after stop: %+v", prior)
			}
			info, err := os.Stat(exit.path(filepath.Join("inbox", "Norain-"+id, ".norain-part")))
			check(t, err)
			if info.Size() < prior.Done {
				t.Fatal("incomplete receiver checkpoint")
			}
		}, func() { exit.connected(seed, true); guest.authorized(exit) })
		after := exit.checkpoint(id)
		if after.Done < prior.Done || after.Total != prior.Total {
			t.Fatalf("receiver lost active checkpoint %+v -> %+v", prior, after)
		}
		t.Logf("PASS active receiver restarted without pause or manual resume, committed %d of %d before restart", prior.Done, prior.Total)
	})
	guest.agreement(exit, false, true)
	for _, n := range []*node{exit, guest, seed} {
		got, err := os.ReadFile(n.path("network.nri"))
		check(t, err)
		if !bytes.Equal(got, roster) {
			t.Fatalf("%s signed roster changed", n.name)
		}
	}
	t.Log("PASS authenticated discovery of temporary exit control address via seed, both fixed roster addresses and signed membership unchanged")
	owner.exe = candidate
	start = time.Now()
	owner.cli("upgrade", "check", "-offline")
	owner.start()
	owner.connected(seed, true)
	owner.connected(exit, true)
	t.Logf("PASS 3.0.0 owner upgraded last, restored identity and paths in %s", time.Since(start).Round(time.Millisecond))

	// All previous sockets, ICE paths, and in-memory grants must disappear.
	// The restarted processes have only the original profiles and arguments.
	guest.stop()
	exit.stop()
	seed.stop()
	owner.stop()
	start = time.Now()
	members := []*node{owner, seed, exit, guest, late}
	for _, n := range members {
		n.start()
		n.reject(instancelock.ErrBusy.Error(), "up", "-loopback", "-family", "4")
		r, err := identity.Read[identity.Roster](n.path("network.nri"))
		check(t, err)
		check(t, r.Verify(fingerprint(owner)))
		if n.status().Version != 5 || digest(t, n.path("network.nri")) != digest(t, oldInvitation) || len(r.Members) != len(members) {
			t.Fatalf("%s roster mismatch after cold restart", n.name)
		}
		for _, want := range members {
			entry, ok := r.Find(fingerprint(want))
			if !ok || entry.Name != want.name || entry.IP.String() != want.ip {
				t.Fatalf("%s lost original signed identity of %s", n.name, want.name)
			}
		}
	}
	for _, n := range []*node{seed, exit, guest, late} {
		n.connected(owner, true)
	}
	guest.connected(exit, false)
	guest.authorized(exit)
	for _, n := range []*node{owner, seed, late} {
		if len(n.proxy().Exits) != 0 {
			t.Fatalf("%s received an unexpected exit", n.name)
		}
	}
	t.Logf("PASS full cold start, 5 signed fingerprints/virtual IPs rechecked on each of 5 nodes, v5 roster and Guest-only exit grant preserved in %s", time.Since(start).Round(time.Millisecond))
	checkPaused()
	checkReverse()
	checkAutomatic()
	t.Log("PASS each duplicate core refused, all three payloads and both endpoints' completed transfer records survived cold restart")

	requester := makeNode("Applicant", candidate, 6)
	requester.cli("network", "request", "-name", requester.name)
	requester.id = requester.cli("network", "id")
	seed.reject("untrusted network", "network", "invite", "-file", requester.path("Applicant.request"), "-id", fingerprint(requester))
	owner.cli("network", "remove", "-name", guest.name)
	for _, n := range []*node{owner, seed, exit, late} {
		n.until("revocation update", func() bool { return n.status().Version == 6 })
		if strings.Contains(n.cli("network", "list"), guest.name) {
			t.Fatalf("%s retained revoked member", n.name)
		}
		n.reject("拒绝相同或更早的成员表", join...)
	}
	if len(exit.proxy().Allow) != 0 {
		t.Fatal("old grant retained")
	}
	t.Log("PASS seed cannot invite, revoked member removed on owner/seed/exit/late, stale v5 rejected, grant withdrawn")
	// The removed peer may not receive the new roster; never count it as
	// synchronized merely because the remaining members reject it.
	select {
	case <-guest.waited:
		if !guest.proc.ProcessState.Success() {
			t.Fatalf("revoked node error %s", guest.stderr.String())
		}
		guest.proc = nil
	default:
		guest.stop()
	}
	late.stop()
	exit.stop()
	seed.stop()
	owner.stop()
}
