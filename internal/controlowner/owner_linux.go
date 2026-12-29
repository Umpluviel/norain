package controlowner

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func listenerPID(port uint16) (int, error) {
	tcp, err := os.Open("/proc/net/tcp")
	if err != nil {
		return 0, errOwner
	}
	defer tcp.Close()
	uid := os.Geteuid()
	inode := listenerInode(tcp, port, uid)
	if inode == "" {
		return 0, errOwner
	}
	return socketOwner("/proc", inode, uid)
}

// Linux exposes the IPv4 address in host-order hex and the port as an
// integer. A listener must be a unique exact bind in our network namespace.
func listenerInode(r io.Reader, port uint16, uid int) string {
	address := binary.NativeEndian.Uint32([]byte{127, 0, 0, 1})
	target := fmt.Sprintf("%08X:%04X", address, port)
	wildcard := fmt.Sprintf("00000000:%04X", port)
	var inode string
	s := bufio.NewScanner(r)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 4 || fields[3] != "0A" {
			continue
		}
		if fields[1] == wildcard {
			return ""
		}
		if fields[1] != target {
			continue
		}
		if inode != "" || len(fields) < 10 || fields[7] != strconv.Itoa(uid) {
			return ""
		}
		n, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || n == 0 {
			return ""
		}
		inode = fields[9]
	}
	if s.Err() != nil {
		return ""
	}
	return inode
}

func socketOwner(root, inode string, uid int) (int, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, errOwner
	}
	socket := "socket:[" + inode + "]"
	var owner int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != uint32(uid) {
			continue
		}
		dir := root + "/" + e.Name() + "/fd"
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue // The process may have exited or be inaccessible.
		}
		for _, fd := range fds {
			if target, err := os.Readlink(dir + "/" + fd.Name()); err == nil && target == socket {
				if owner != 0 {
					return 0, errOwner // Several processes inherited the listener.
				}
				owner = pid
				break
			}
		}
	}
	if owner == 0 {
		return 0, errOwner
	}
	return owner, nil
}
