package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"time"

	"norain.local/norain/internal/monitor"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/watchdog"
)

var globalAnalyzer = monitor.NewAnalyzer(false, 512)

func runMonitorExtra(role, cmd string, opts map[string]string) (Result, error) {
	if err := checkModuleEnabled(role, "monitor", opts); err != nil {
		return nil, err
	}
	if cmd == "monitor local" {
		ifaces, err := monitor.InspectLocalTraffic()
		if err != nil {
			return nil, err
		}
		return Result{
			"role":       role[:1],
			"interfaces": ifaces,
			"network_io": false,
		}, nil
	}
	if cmd == "monitor flows" {
		if err := checkModuleEnabled(role, "traffic_analyze", opts); err != nil {
			return nil, err
		}
		return Result{
			"summary":    globalAnalyzer.Summary(),
			"flows":      globalAnalyzer.List(),
			"network_io": false,
		}, nil
	}
	return nil, errors.New("UNSUPPORTED")
}

func runBlockMonitor(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "block", opts); err != nil {
		return nil, err
	}
	if err := checkModuleEnabled(role, "watchdog", opts); err != nil {
		return nil, err
	}
	target := opts["--target"]
	if target == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	intervalSec := 5
	if opts["--interval"] != "" {
		v, err := strconv.Atoi(opts["--interval"])
		if err != nil || v < 1 || v > 300 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		intervalSec = v
	}
	graceSec := 15
	if opts["--grace"] != "" {
		v, err := strconv.Atoi(opts["--grace"])
		if err != nil || v < intervalSec || v > 3600 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		graceSec = v
	}
	if flags["--dry-run"] {
		return Result{
			"action":       "block_monitor",
			"target":       target,
			"interval_sec": intervalSec,
			"grace_sec":    graceSec,
			"auto_recover": flags["--auto-recover"],
			"applied":      false,
			"network_io":   false,
		}, nil
	}
	dm, err := watchdog.NewDeadmanMonitor(watchdog.DeadmanOptions{
		Target:      target,
		Interval:    time.Duration(intervalSec) * time.Second,
		GraceWindow: time.Duration(graceSec) * time.Second,
		AutoRecover: flags["--auto-recover"],
		OnBlock: func(reason string) error {
			fmt.Fprintf(os.Stderr, "[norain block-monitor] %s -> engaging isolation block\n", reason)
			_, err := callLocalNode(role, opts, nrp.Object{"action": "block_set", "isolated": true})
			return err
		},
		OnUnblock: func(reason string) error {
			fmt.Fprintf(os.Stderr, "[norain block-monitor] %s -> releasing isolation block\n", reason)
			_, err := callLocalNode(role, opts, nrp.Object{"action": "block_set", "isolated": false})
			return err
		},
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	fmt.Fprintf(os.Stderr, "[norain block-monitor] watching %s (interval=%ds, grace=%ds, Ctrl+C to stop)\n", target, intervalSec, graceSec)
	err = dm.Run(ctx)
	return Result{"state": dm.State()}, err
}

func runWatchdogStart(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "watchdog", opts); err != nil {
		return nil, err
	}
	maxRestarts := 5
	if opts["--max-restarts"] != "" {
		v, err := strconv.Atoi(opts["--max-restarts"])
		if err != nil || v < 1 || v > 50 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		maxRestarts = v
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	childArgs := []string{"start"}
	if opts["--home"] != "" {
		childArgs = append(childArgs, "--home", opts["--home"])
	}
	if opts["--host"] != "" {
		childArgs = append(childArgs, "--host", opts["--host"])
	}
	if opts["--port"] != "" {
		childArgs = append(childArgs, "--port", opts["--port"])
	}
	if flags["--dry-run"] {
		return Result{
			"action":       "watchdog_start",
			"executable":   exe,
			"args":         childArgs,
			"max_restarts": maxRestarts,
			"applied":      false,
			"network_io":   false,
		}, nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	restarts, err := watchdog.Supervise(ctx, watchdog.SupervisorOptions{
		Executable:  exe,
		Args:        childArgs,
		MaxRestarts: maxRestarts,
		Backoff:     2 * time.Second,
	})
	return Result{"state": "stopped", "restarts": restarts}, err
}
