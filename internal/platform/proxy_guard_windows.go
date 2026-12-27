package platform

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// This helper can only roll back the parent transaction. It is never given a
// proxy configuration, password, path to the journal or user-controlled key.
const guardArg = "--internal-proxy-recovery"

func ProxyGuardMain(args []string) bool {
	if len(args) != 1 || args[0] != guardArg {
		return false
	}
	if err := watchOwner(os.Stdin, os.Stdout, recoverOwner); err != nil {
		os.Exit(4)
	}
	return true
}

func watchOwner(in io.Reader, out io.Writer, restore func(string) error) error {
	var token [32]byte
	if _, err := io.ReadFull(in, token[:]); err != nil {
		return err
	}
	if _, err := out.Write([]byte{'R'}); err != nil {
		return err
	}
	var b [1]byte
	n, _ := io.ReadFull(in, b[:])
	if n == 1 && b[0] == 'D' {
		return nil
	}
	return restore(hex.EncodeToString(token[:]))
}

func recoverOwner(owner string) error {
	// Process teardown can close the pipe before it releases the mutex.
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := openProxy()
		if errors.Is(err, ErrProxyBusy) && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if err != nil {
			return err
		}
		defer r.close()
		return rollbackOwned(r, owner)
	}
}

func recoveryError(err error) error {
	if err == nil || errors.Is(err, ErrProxyExternal) {
		return err
	}
	return ErrProxyRecovery
}

func EnableProxy(address string, onGuardLost func()) (func() error, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, ErrProxyGuard
	}
	cmd := exec.Command(path, guardArg)
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	r, err := openProxy()
	if err != nil {
		return nil, err
	}
	restore, err := guardedProxy(r, address, cmd, onGuardLost)
	if err != nil {
		r.close()
		return nil, err
	}
	return sync.OnceValue(func() error { defer r.close(); return restore() }), nil
}

// Hold the registry lease in the foreground process. The watcher is armed
// before the first registry write. A killed watcher stops the forwarder, so
// the foreground process can restore the original values itself.
func guardedProxy(s proxyStore, address string, cmd *exec.Cmd, onGuardLost func()) (func() error, error) {
	var token [32]byte
	rand.Read(token[:])
	owner := hex.EncodeToString(token[:])
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, ErrProxyGuard
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, ErrProxyGuard
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, ErrProxyGuard
	}
	timeout := time.AfterFunc(6*time.Second, func() { _ = cmd.Process.Kill() })
	var ready [1]byte
	if _, err = in.Write(token[:]); err == nil {
		_, err = io.ReadFull(out, ready[:])
	}
	if !timeout.Stop() || err != nil || ready[0] != 'R' {
		in.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, ErrProxyGuard
	}
	var closing atomic.Bool
	exited := make(chan error, 1)
	go func() {
		e := cmd.Wait()
		if !closing.Load() {
			onGuardLost()
			e = ErrProxyGuard
		}
		exited <- e
	}()
	disarm := func() error {
		closing.Store(true)
		_, err := in.Write([]byte{'D'})
		_ = in.Close()
		select {
		case e := <-exited:
			if e != nil || err != nil {
				return ErrProxyGuard
			}
		case <-time.After(4 * time.Second):
			_ = cmd.Process.Kill()
			return ErrProxyGuard
		}
		return nil
	}
	if e := beginOwned(s, address, owner); e != nil {
		_ = disarm()
		return nil, e
	}
	return sync.OnceValue(func() error {
		e := recoveryError(rollbackOwned(s, owner))
		guardErr := disarm()
		if e != nil {
			return e
		}
		return guardErr
	}), nil
}
