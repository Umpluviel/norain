//go:build linux && norain_guest

// Test-only PID 1 for a disposable, diskless QEMU guest.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"norain.local/norain/internal/version"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func run(name string, args ...string) map[string]any {
	fmt.Println("RUN", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	fmt.Print(string(raw))
	must(err)
	var result map[string]any
	must(json.Unmarshal(raw, &result))
	return result
}

func checkBinary(b binary, configs []string) {
	name := "/" + b.Name
	data, err := os.ReadFile(name)
	must(err)
	hash := fmt.Sprintf("%x", sha256.Sum256(data))
	info := run(name, "--version", "--json")
	if hash != b.SHA256 || info["os"] != "linux" || info["arch"] != "amd64" || info["role"] != b.Role || info["version"] != version.Current {
		panic("invalid release binary " + name)
	}
	if b.Role == "desktop" {
		v := run(name, "--dry-run", "--json")
		if v["applied"] != false || v["network_io"] != false || v["open_browser"] != false || v["version"] != version.Current || v["role"] != "desktop" {
			panic("desktop dry run must report applied=false")
		}
		fmt.Println("NORAIN_VM_DESKTOP dry-run applied=false")
	}
	fmt.Println("NORAIN_VM_BINARY", b.Name, hash)
	for _, role := range b.roles() {
		for _, cfg := range configs {
			args := []string{"check", "--config", "/configs/" + cfg + ".toml", "--json"}
			if b.Role == "S+C" {
				args = append([]string{map[string]string{"C": "client", "S": "server"}[role]}, args...)
			}
			v := run(name, args...)
			if v["role"] != role || v["platform"] != "linux" || v["valid"] != true || v["network_io"] != false {
				panic("config check failed " + name + " " + cfg)
			}
			fmt.Println("NORAIN_VM_CHECK", b.Name, role, cfg)
		}
	}
}

// Only the separately tagged cross-platform guest populates this hook.
var crossTest func(manifest) error

func reportCapacity(stage string) {
	var fs syscall.Statfs_t
	must(syscall.Statfs("/tmp", &fs))
	fmt.Printf("GUEST storage stage=%s path=/tmp block_size=%d total_bytes=%d available_bytes=%d\n",
		stage, fs.Bsize, fs.Blocks*uint64(fs.Bsize), fs.Bavail*uint64(fs.Bsize))
}

func main() {
	if os.Getpid() != 1 || os.Getenv("NORAIN_DISPOSABLE") != "1" {
		fmt.Println("requires isolated test guest")
		os.Exit(2)
	}
	must(syscall.Mount("proc", "/proc", "proc", 0, ""))
	line, err := os.ReadFile("/proc/cmdline")
	must(err)
	if !slices.Contains(strings.Fields(string(line)), "norain.guest=phase2") {
		panic("unexpected environment")
	}
	defer func() {
		if e := recover(); e != nil {
			fmt.Println("NORAIN_VM_FAIL", e)
		}
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	// Enable only the loopback device in this ephemeral, NIC-free guest.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	must(err)
	var ifreq [40]byte
	copy(ifreq[:], "lo")
	ifreq[16] = syscall.IFF_UP
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifreq))); errno != 0 {
		panic(errno)
	}
	syscall.Close(fd)
	version, err := os.ReadFile("/proc/version")
	must(err)
	fmt.Printf("GUEST %s/%s %s", runtime.GOOS, runtime.GOARCH, version)
	raw, err := os.ReadFile("/manifest.json")
	must(err)
	var plan manifest
	must(json.Unmarshal(raw, &plan))
	if crossTest != nil {
		must(crossTest(plan))
		fmt.Println("NORAIN_VM_CROSS_PASS")
		return
	}
	if plan.SetupOnly {
		if !slices.Equal(plan.Packages, setupManifest().Packages) || len(plan.Binaries)+len(plan.Configs) != 0 {
			panic("invalid installer test manifest")
		}
		fmt.Println("NORAIN_VM_SETUP_ONLY")
	} else {
		if len(plan.Binaries) == 0 || len(plan.Packages) == 0 || len(plan.Configs) == 0 {
			panic("incomplete guest manifest")
		}
		reportCapacity("startup")
		for _, b := range plan.Binaries {
			checkBinary(b, plan.Configs)
		}
		checkLab()
		fmt.Println("NORAIN_VM_LAB_OK")
	}
	failed := false
	for _, pkg := range plan.Packages {
		if pkg == "internal/nrp" {
			reportCapacity("before_nrp")
		}
		fmt.Println("NORAIN_VM_SUITE", pkg)
		cmd := exec.Command("/"+suiteFile(pkg), "-test.v", "-test.timeout=5m")
		cmd.Dir = path.Join("/", pkg)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Println("NORAIN_VM_FAIL", pkg, err)
			failed = true
			continue
		}
		fmt.Println("NORAIN_VM_SUITE_OK", pkg)
	}
	if !failed {
		fmt.Println("NORAIN_VM_PASS")
	}
}

func checkLab() {
	run("/norain-server", "lab", "init", "--home", "/lab", "--yes", "--json")
	for role, exe := range map[string]string{"C1": "/norain", "S1": "/norain-server"} {
		id := run(exe, "identity", "show", "--home", "/lab/"+role, "--json")
		if id["device"] != role || id["key_storage"] != "linux-owner-only" {
			panic("identity " + role)
		}
	}
	apply := run("/norain-server", "config", "apply", "--config", "/configs/server.toml", "--home", "/lab/S1", "--op", "first", "--json")
	if apply["applied"] != true || apply["revision"] != float64(1) {
		panic("config apply")
	}
	procs := map[string]*exec.Cmd{}
	locator := ""
	for _, role := range []string{"S1", "C1", "C2"} {
		exe := "/norain"
		if role == "S1" {
			exe += "-server"
		}
		home := "/lab/" + role
		p := exec.Command(exe, "start", "--home", home, "--json")
		p.Stdout = os.Stdout
		p.Stderr = os.Stderr
		must(p.Start())
		procs[role] = p
		var a struct{ Port int }
		for i := 0; i < 150; i++ {
			if b, e := os.ReadFile(home + "/runtime.json"); e == nil && json.Unmarshal(b, &a) == nil && a.Port > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if a.Port == 0 {
			panic("start failed")
		}
		if role == "S1" {
			locator = "S1@" + strconv.Itoa(a.Port)
		} else {
			v := run(exe, "connect", locator, "--home", home, "--json")
			if v["ttl_seconds"] != float64(90) || v["registered"] != role || v["locator"] != "S1" {
				panic("registration " + role)
			}
		}
	}
	peer := run("/norain", "network", "connect", "C2", "--home", "/lab/C1", "--json")
	client := run("/norain-server", "client", "C1", "status", "--home", "/lab/S1", "--json")
	if peer["target"] != "C2" || peer["state"] != "running" || client["target"] != "C1" || client["state"] != "running" {
		panic("peer status")
	}
	for _, role := range []string{"C1", "C2", "S1"} {
		p := procs[role]
		run(p.Path, "stop", "--home", "/lab/"+role, "--json")
		must(p.Wait())
	}
	rollback := run("/norain-server", "config", "rollback", "--home", "/lab/S1", "--op", "restore", "--json")
	if rollback["revision"] != float64(2) || rollback["applied"] != true {
		panic("config rollback")
	}
}
