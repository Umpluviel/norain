//go:build linux && powerguest

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func read(name string) []byte   { b, e := os.ReadFile(name); must(e); return b }
func digest(name string) string { return fmt.Sprintf("%x", sha256.Sum256(read(name))) }
func run(exe string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, exe, args...)
	c.WaitDelay = 2 * time.Second
	b, e := c.CombinedOutput()
	if e != nil {
		panic(fmt.Sprintf("%s %v %s", exe, e, b))
	}
	return strings.TrimSpace(string(b))
}

const dir = "/disk/app"
const profile = "/disk/config"
const bin = dir + "/norain3"

var ver = os.Getenv("BASELINE")
var original = os.Getenv("ORIGINAL") == "true"
var checkpoint = os.Getenv("CHECKPOINT")

func main() {
	if os.Getpid() != 1 || os.Getenv("NORAIN_DISPOSABLE") != "1" || (ver != "3.0.0" && ver != "3.0.1") {
		os.Exit(2)
	}
	must(unix.Mount("proc", "/proc", "proc", 0, ""))
	require(slices.Contains(strings.Fields(string(read("/proc/cmdline"))), "norain.guest=power"), "bad kernel arguments")
	defer func() {
		if e := recover(); e != nil {
			fmt.Println("POWERLOSS_FAIL", e)
		}
		unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	ifaces, e := net.Interfaces()
	must(e)
	require(len(ifaces) == 1 && ifaces[0].Name == "lo", "guest not isolated")
	fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(e)
	req, e := unix.NewIfreq("lo")
	must(e)
	must(unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req))
	req.SetUint16(req.Uint16() | unix.IFF_UP)
	must(unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req))
	unix.Close(fd)
	must(unix.Mount("sysfs", "/sys", "sysfs", 0, ""))
	for _, mod := range []string{"virtio_blk", "mbcache", "ext2"} {
		must(unix.InitModule(read("/"+mod+".ko"), ""))
	}
	for i := 0; i < 80; i++ {
		if _, e := os.Stat("/sys/block/vda/dev"); e == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var major, minor uint32
	_, e = fmt.Sscanf(string(read("/sys/block/vda/dev")), "%d:%d", &major, &minor)
	must(e)
	require(strings.TrimSpace(string(read("/sys/block/vda/size"))) == "262144", "unexpected device size")
	must(unix.Mknod("/dev/vda", unix.S_IFBLK|0600, int(unix.Mkdev(major, minor))))
	mode := os.Getenv("MOUNT_MODE")
	require(mode == "sync" || mode == "async", "unexpected ext2 mount mode")
	var flags uintptr
	if mode == "sync" {
		flags = unix.MS_SYNCHRONOUS
	}
	must(unix.Mount("/dev/vda", "/disk", "ext2", flags, ""))
	var fs unix.Statfs_t
	must(unix.Statfs("/disk", &fs))
	require((fs.Flags&unix.ST_SYNCHRONOUS != 0) == (mode == "sync"), "kernel mount flags differ from requested mode")
	fmt.Println("VOLUME ext2", mode, "128MiB Linux", strings.Fields(string(read("/proc/version")))[2])
	must(os.Setenv("HOME", "/disk"))
	switch os.Getenv("PHASE") {
	case "probe":
		probe()
	case "interrupt":
		interrupt()
	case "recut":
		recut()
	case "recover":
		recoverDisk()
	default:
		panic("invalid phase")
	}
}

// Standalone experiment, never run on a disk with an installer transaction.
func probe() {
	must(os.Mkdir(profile, 0700))
	d, e := os.Open(profile)
	must(e)
	defer d.Close()
	for _, variant := range []string{"directory-only", "file-before-link", "file-after-link"} {
		path := profile + "/lock-" + variant
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(e)
		if variant == "file-before-link" {
			must(f.Sync())
		}
		if variant != "file-after-link" {
			must(f.Close())
		}
		must(os.Link(path, path+"-alias"))
		if variant == "file-after-link" {
			must(f.Sync())
			must(f.Close())
		}
		must(d.Sync())
	}
	trace("probe")
	fmt.Println("NORAIN_POWER_CUT " + ver)
	time.Sleep(30 * time.Second)
	panic("host did not power off")
}

func journalPath() string {
	stages, e := filepath.Glob(dir + "/.install-*/journal.json")
	must(e)
	require(len(stages) == 1, "missing unique journal")
	return stages[0]
}

func inspect(expected string) string {
	path := journalPath()
	var j struct {
		Phase, OldCore string
		Files          []struct{ Name, New string }
	}
	must(json.Unmarshal(read(path), &j))
	if expected == "stopping" || expected == "locked" {
		require(j.Phase == expected && len(j.Files) == 0, "unexpected pre-switch checkpoint "+j.Phase)
		require(digest(bin) == j.OldCore, "old core changed before switch")
		candidate := filepath.Join(filepath.Dir(path), "norain3")
		next := digest(candidate)
		require(next != j.OldCore && next == digest(filepath.Join(filepath.Dir(path), "check-core")), "unexpected staged candidate")
		_, err := os.Lstat(profile + "/write.lock")
		require(expected == "locked" && err == nil || expected == "stopping" && os.IsNotExist(err), "wrong write lock state")
		fmt.Println("JOURNAL", j.Phase, "files 0 original on disk, candidate staged")
		return next
	}
	require(j.Phase == expected && len(j.Files) > 0, "unexpected checkpoint "+j.Phase)
	last := j.Files[len(j.Files)-1]
	require(last.Name == "norain3" && digest(bin) == last.New && last.New != j.OldCore, "new program not switched")
	require(digest(filepath.Dir(path)+"/previous/norain3") == j.OldCore, "missing previous core")
	if expected == "starting" {
		_, e := os.Lstat(profile + "/write.lock")
		require(os.IsNotExist(e), "write lock retained at 90 percent")
		tokens, e := filepath.Glob(profile + "/.norain-lock-*")
		must(e)
		require(len(tokens) == 0, "token retained at 90 percent")
		procs, e := filepath.Glob("/proc/[0-9]*/exe")
		must(e)
		for _, p := range procs {
			exe, e := os.Readlink(p)
			require(e != nil || exe != bin, "candidate already running at interruption")
		}
		fmt.Println("STARTING write_lock=absent token=absent running_core=none")
	}
	fmt.Println("JOURNAL", j.Phase, "files", len(j.Files), "new core visible, original backed up")
	return last.New
}

func trace(label string) {
	if original {
		return
	}
	d, e := os.Open(profile)
	must(e)
	defer d.Close()
	names, e := d.Readdirnames(-1)
	must(e)
	for _, name := range names {
		if strings.Contains(name, "lock") || strings.HasSuffix(name, ".log") {
			var st unix.Stat_t
			err := unix.Lstat(profile+"/"+name, &st)
			fmt.Printf("VFS %s name=%s ino=%d links=%d err=%v\n", label, name, st.Ino, st.Nlink, err)
		}
	}
	fmt.Println("DISK_TRACE", label)
}

func cut(p *exec.Cmd) {
	must(p.Process.Signal(unix.SIGSTOP))
	fmt.Println("INTERRUPT checkpoint="+checkpoint, "signal=SIGSTOP")
	trace("pre-cut")
	inspect(checkpoint)
	fmt.Println("NORAIN_POWER_CUT " + ver)
	time.Sleep(30 * time.Second)
	panic("host did not power off")
}

// The first journal rename in --recover is restoring. Observe that event
// without touching any transaction file. Reject a late stop if the core
// has already moved back, rather than accepting the wrong checkpoint.
func recut() {
	inspect("switching")
	trace("before-first-recover")
	fd, e := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	must(e)
	defer unix.Close(fd)
	_, e = unix.InotifyAddWatch(fd, filepath.Dir(journalPath()), unix.IN_MOVED_TO)
	must(e)
	p := exec.Command("/candidate", "--yes", "--dir", dir, "--recover")
	p.Stdout, p.Stderr = os.Stdout, os.Stderr
	must(p.Start())
	buf := make([]byte, 4096)
	end := time.Now().Add(150 * time.Second)
	for {
		require(time.Now().Before(end), "timeout waiting for restoring")
		ready, e := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 1000)
		if e == unix.EINTR || ready == 0 {
			continue
		}
		must(e)
		n, e := unix.Read(fd, buf)
		if e == unix.EINTR {
			continue
		}
		must(e)
		require(n > unix.SizeofInotifyEvent, "missing inotify name")
		name := unix.ByteSliceToString(buf[unix.SizeofInotifyEvent:n])
		require(name == "journal.json", "unexpected rename during recovery")
		cut(p)
	}
}

func interrupt() {
	run("/"+ver, "--yes", "--dir", dir, "--profile", profile, "--path=false")
	require(run(bin, "version") == "Norain "+ver, "wrong baseline")
	run(bin, "network", "create", "-name", "Owner", "-addr", "127.0.0.1:40660")
	refs := map[string]string{}
	for _, name := range []string{bin, dir + "/norain.profile", profile + "/device.key", profile + "/network.nri", dir + "/README.md"} {
		refs[name] = digest(name)
	}
	b, e := json.Marshal(refs)
	must(e)
	must(os.WriteFile("/disk/original.json", b, 0600))
	// Establish a durable baseline before starting either the old daemon or
	// the candidate. Never issue a sync during the transaction or on reboot.
	unix.Sync()
	run(bin, "start", "-loopback", "-family", "4")
	fmt.Println("BASELINE", ver, "running before upgrade")
	p := exec.Command("/candidate", "--yes", "--dir", dir)
	pipe, e := p.StdoutPipe()
	must(e)
	p.Stderr = os.Stderr
	must(p.Start())
	scanner := bufio.NewScanner(pipe)
	progress := map[string]string{"stopping": "55%", "locked": "60%", "switching": "76%", "starting": "90%"}[checkpoint]
	require(progress != "", "unrecognized cut phase")
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if checkpoint == "starting" && strings.HasPrefix(line, "85%") {
			// The new core completed identity verification. Prevent the next
			// exec of this one inode in the disposable guest from winning a
			// race against the stdout reader on a second vCPU. Do not alter
			// permissions, installer code, launch arguments or disk contents.
			// The VM is cut at 90%, without granting the pending exec.
			fd, err := unix.FanotifyInit(unix.FAN_CLOEXEC|unix.FAN_CLASS_CONTENT, unix.O_RDONLY|unix.O_CLOEXEC)
			must(err)
			defer unix.Close(fd)
			must(unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_OPEN_EXEC_PERM, unix.AT_FDCWD, bin))
			fmt.Println("STARTING exec gate armed after verification")
		}
		if strings.HasPrefix(line, progress) {
			// Inspect the persistent journal and live processes after SIGSTOP.
			// A progress message alone is not proof of the interruption point.
			cut(p)
		}
	}
	must(scanner.Err())
	must(p.Wait())
	panic("did not reach " + progress)
}

func recoverDisk() {
	wantCore := inspect(checkpoint)
	var refs map[string]string
	must(json.Unmarshal(read("/disk/original.json"), &refs))
	require(len(refs) == 5, "invalid baseline manifest")
	trace("before-recover")
	start := time.Now()
	func() {
		defer trace("after-recover")
		run("/candidate", "--yes", "--dir", dir, "--recover")
	}()
	elapsed := time.Since(start)
	validateRefs(refs, true)
	require(run(bin, "version") == "Norain "+ver, "wrong restored version")
	oldPID := live()
	fmt.Printf("RECOVERED %s elapsed=%s previous_core=exact device=exact roster=exact IP=10.66.0.1 args=preserved instances=1 pid=%s\n", ver, elapsed, oldPID)
	if !original {
		start = time.Now()
		run("/candidate", "--yes", "--dir", dir)
		elapsed = time.Since(start)
		require(digest(bin) == wantCore, "reinstall differs from interrupted candidate")
		validateRefs(refs, false)
		newPID := live()
		require(newPID != oldPID, "old core still running")
		target := run(bin, "version")
		require(target == "Norain 3.0.2-dev.2", "wrong candidate version: "+target)
		fmt.Printf("REUPGRADED %s -> %s elapsed=%s core_sha256=%s device=exact roster=exact IP=10.66.0.1 args=preserved instances=1 pid=%s\n", ver, target, elapsed, wantCore, newPID)
	}
	run(bin, "stop")
	require(strings.Contains(run(bin, "network", "id"), "Owner"), "wrong owner")
	fmt.Println("NORAIN_RECOVERED " + ver)
}

func validateRefs(refs map[string]string, restored bool) {
	for _, name := range []string{bin, dir + "/norain.profile", profile + "/device.key", profile + "/network.nri", dir + "/README.md"} {
		if !restored && (name == bin || name == dir+"/README.md") {
			continue
		}
		require(digest(name) == refs[name], "changed "+name)
	}
	for _, pattern := range []string{dir + "/.install-*", profile + "/.norain-lock-*", profile + "/write.lock"} {
		left, e := filepath.Glob(pattern)
		must(e)
		require(len(left) == 0, "transaction residue "+pattern)
	}
}

func live() string {
	var s struct {
		IP      string
		Version int
		At      time.Time
	}
	must(json.Unmarshal([]byte(run(bin, "status", "-json")), &s))
	require(s.IP == "10.66.0.1" && s.Version == 1 && time.Since(s.At) < 10*time.Second, "wrong or stale identity")
	pid := ""
	procs, e := filepath.Glob("/proc/[0-9]*/cmdline")
	must(e)
	for _, proc := range procs {
		data, e := os.ReadFile(proc)
		args := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
		if up := slices.Index(args, "up"); e == nil && up >= 0 && strings.HasSuffix(args[0], "/norain3") {
			require(pid == "", "duplicate live instances")
			pid = filepath.Base(filepath.Dir(proc))
			exe, e := os.Readlink(filepath.Dir(proc) + "/exe")
			must(e)
			require(exe == bin && slices.Equal(args[up+1:], []string{"-loopback", "-family", "4"}), "stale core or changed launch arguments")
		}
	}
	require(pid != "", "missing live core")
	return pid
}
