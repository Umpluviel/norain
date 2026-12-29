//go:build linux && tunguardguest

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func stagePhase() string {
	files, err := filepath.Glob(installDir + "/.install-*/journal.json")
	must(err)
	if len(files) == 0 {
		return "none"
	}
	require(len(files) == 1, "ambiguous installer transaction")
	var record struct{ Phase string }
	must(json.Unmarshal([]byte(read(files[0])), &record))
	return record.Phase
}

// Only PID 1 in the flagged NIC-less guest calls this. The pidfd is pinned
// before checking the new binary and the isolated installation's arguments.
// No PID is supplied by the host or inferred from the list of running tasks.
func lateFailure(mode string, oldPID int) {
	const prefs = consumer + "/proxy-settings.json"
	ctx, cancel := context.WithTimeout(context.Background(), 130*time.Second)
	defer cancel()
	run := exec.CommandContext(ctx, "/setup", "--yes", "--dir", installDir)
	var logs bytes.Buffer
	run.Stdout, run.Stderr = &logs, &logs
	started := time.Now()
	must(run.Start())
	done := make(chan error, 1)
	go func() { done <- run.Wait() }()
	var raw []byte
	for len(raw) == 0 {
		select {
		case err := <-done:
			panic(fmt.Sprintf("setup exited before policy publication %v: %s", err, logs.String()))
		case <-time.After(15 * time.Millisecond):
			var err error
			raw, err = os.ReadFile(prefs)
			if err != nil && !os.IsNotExist(err) {
				panic(err)
			}
		}
	}
	seen := time.Now()
	var p struct {
		Enabled                bool
		Mode, Interface, Rules string
		Capture                []string
	}
	must(json.Unmarshal(raw, &p))
	require(p.Enabled && p.Mode == "custom" && p.Interface == "lan" && p.Rules == "MATCH,REJECT" && slices.Equal(p.Capture, []string{"198.51.100.0/24"}), "candidate did not publish expected preferences")
	var ep struct {
		PID         int
		CoreVersion string
	}
	must(json.Unmarshal([]byte(read(consumer+"/control.key")), &ep))
	require(ep.PID > 1 && ep.PID != oldPID && ep.CoreVersion != "", "missing new endpoint")
	fd, e := unix.PidfdOpen(ep.PID, 0)
	must(e)
	defer unix.Close(fd)
	proc := "/proc/" + strconv.Itoa(ep.PID)
	exe, e := os.Readlink(proc + "/exe")
	must(e)
	args := strings.Split(read(proc+"/cmdline"), "\x00")
	require(exe == installed && slices.Contains(args, "up") && slices.Contains(args, "home0"), "unexpected candidate executable or arguments")
	require(stagePhase() == "starting", "policy published outside expected handoff window")
	checkCaptureRange(false)
	sig := unix.SIGKILL
	if mode == "interrupt" {
		sig = unix.SIGINT
	}
	must(unix.PidfdSendSignal(fd, sig, nil, 0))
	fmt.Printf("INJECT late %s old_pid=%d new_pid=%d version=%s phase=starting policy=active published=%v signaled_after=%v\n", mode, oldPID, ep.PID, ep.CoreVersion, seen.Sub(started), time.Since(seen))
	err := <-done
	fmt.Printf("ROLLBACK setup=%v elapsed=%s phase=%s\n%s\n", err, time.Since(started), stagePhase(), strings.TrimSpace(logs.String()))
	require(err != nil && ctx.Err() == nil, "setup unexpectedly succeeded or timed out")
	for _, name := range []string{"proxy-settings.json", "routes-recovery.json"} {
		_, e := os.Stat(consumer + "/" + name)
		fmt.Printf("POST-FAILURE %s exists=%t\n", name, e == nil)
	}
	fmt.Println(ip("-details", "-4", "rule", "show"))
	if stagePhase() != "none" {
		retry := exec.CommandContext(ctx, "/setup", "--yes", "--dir", installDir)
		out, e := retry.CombinedOutput()
		fmt.Printf("RETRY setup=%v phase=%s\n%s\n", e, stagePhase(), strings.TrimSpace(string(out)))
		require(e == nil && stagePhase() == "none", "automatic rollback and retry did not finish")
	}
}
