package main

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func requireRecoveryRights() error         { return nil }
func watchRecovery(*admin) (func(), error) { return func() {}, nil }
func runningNodes() ([]runningNode, error) {
	list, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var nodes []runningNode
	var failures error
	for _, ent := range list {
		pid, e := strconv.Atoi(ent.Name())
		if e != nil || pid == os.Getpid() {
			continue
		}
		base := filepath.Join("/proc", ent.Name())
		comm, e := os.ReadFile(filepath.Join(base, "comm"))
		if e != nil || strings.TrimSpace(string(comm)) != "norain3" {
			continue
		}
		image, e := os.Readlink(filepath.Join(base, "exe"))
		if e != nil {
			if !os.IsNotExist(e) {
				failures = errors.Join(failures, e)
			}
			continue
		}
		raw, e := os.ReadFile(filepath.Join(base, "cmdline"))
		if e != nil || len(raw) == 0 {
			continue
		}
		args := strings.Split(string(bytes.TrimSuffix(raw, []byte{0})), "\x00")
		cwd, _ := os.Readlink(filepath.Join(base, "cwd"))
		dir, ok := runningProfile(args[1:], image, cwd)
		if !ok {
			continue
		}
		info, e := buildinfo.ReadFile(filepath.Join(base, "exe"))
		if e == nil && info.Path == "norain.local/norain/cmd/norain" {
			nodes = append(nodes, runningNode{pid, dir, image})
		}
	}
	return nodes, failures
}
func requestRecoveryStop(n runningNode) error {
	if n.image == "" {
		return errors.New("未核实进程归属")
	}
	p, e := os.FindProcess(n.pid)
	if e != nil {
		return e
	}
	defer p.Release()
	link := "/proc/" + strconv.Itoa(n.pid) + "/exe"
	image, e := os.Readlink(link)
	if os.IsNotExist(e) {
		return nil
	}
	info, err := buildinfo.ReadFile(link)
	if e != nil || image != n.image || err != nil || info.Path != "norain.local/norain/cmd/norain" {
		return errors.New("进程已变化")
	}
	return p.Signal(os.Interrupt)
}
