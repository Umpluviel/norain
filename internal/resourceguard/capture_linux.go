package resourceguard

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Abstract sockets cannot be replaced by a symlink. Verify a publisher in
// the same kernel namespace before accepting even the fixed-size interface ID.
func permitted(uid uint32, pid int32) bool {
	if uid == 0 {
		return true
	}
	if pid <= 0 {
		return false
	}
	dir := "/proc/" + strconv.Itoa(int(pid))
	for _, ns := range []string{"user", "net"} {
		peer, err := os.Stat(dir + "/ns/" + ns)
		if err != nil {
			return false
		}
		self, err := os.Stat("/proc/self/ns/" + ns)
		if err != nil || !os.SameFile(peer, self) {
			return false
		}
	}
	b, err := os.ReadFile(dir + "/status")
	if err != nil {
		return false
	}
	sameUID := false
	for _, line := range strings.Split(string(b), "\n") {
		if raw, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(raw)
			sameUID = len(fields) == 4 && fields[1] == strconv.FormatUint(uint64(uid), 10)
		}
		if raw, ok := strings.CutPrefix(line, "CapEff:"); ok {
			mask, err := strconv.ParseUint(strings.TrimSpace(raw), 16, 64)
			return sameUID && err == nil && mask&(1<<unix.CAP_NET_ADMIN) != 0
		}
	}
	return false
}

func publish(key string, id adapterID) (func() error, error) {
	if !permitted(uint32(os.Geteuid()), int32(os.Getpid())) {
		return nil, unix.EPERM
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + key, Net: "unix"})
	if errors.Is(err, unix.EADDRINUSE) {
		return nil, ErrBusy
	}
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Keep serving once a transient descriptor shortage clears.
				time.Sleep(25 * time.Millisecond)
				continue
			}
			c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_, _ = c.Write(id[:])
			c.Close()
		}
	}()
	return func() error {
		err := l.Close()
		<-done
		return err
	}, nil
}

func captureInterface(key string, list listInterfaces) (*net.Interface, error) {
	c, err := net.DialTimeout("unix", "@"+key, 200*time.Millisecond)
	if errors.Is(err, unix.ECONNREFUSED) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(ErrCapture, err)
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, errors.Join(ErrCapture, err)
	}
	var cred *unix.Ucred
	var probe error
	err = raw.Control(func(fd uintptr) { cred, probe = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || probe != nil || cred == nil || !permitted(cred.Uid, cred.Pid) {
		return nil, ErrCapture
	}
	var id adapterID
	if err = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		return nil, errors.Join(ErrCapture, err)
	}
	if _, err = io.ReadFull(c, id[:]); err != nil {
		return nil, errors.Join(ErrCapture, err)
	}
	return locate(id, list)
}
