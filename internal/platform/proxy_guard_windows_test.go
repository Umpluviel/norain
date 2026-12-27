package platform

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Use the production REG_SZ/DWORD adapter, but only under a random volatile
// test key. Never open Internet Settings or send WinINet notifications here.
type sandboxProxy struct{ *registry }

func (s sandboxProxy) confirm(address string) error {
	current, e := s.get("ProxyServer")
	if e != nil || !same(current, &address) {
		return ErrProxyUnconfirmed
	}
	return nil
}

func (sandboxProxy) refresh() error { return nil }

func sandboxKey(id string) (*uint16, error) {
	if _, err := hex.DecodeString(id); err != nil || len(id) != 32 {
		return nil, errors.New("bad test id")
	}
	return windows.UTF16PtrFromString("Software\\NorainProxyTest-" + id)
}

func newSandbox(t *testing.T) (string, sandboxProxy) {
	t.Helper()
	var b [16]byte
	rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	name, _ := sandboxKey(id)
	var h windows.Handle
	var disposition uint32
	dll := windows.NewLazySystemDLL("advapi32.dll")
	rc, _, _ := dll.NewProc("RegCreateKeyExW").Call(uintptr(windows.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(name)), 0, 0, 1, windows.KEY_QUERY_VALUE|windows.KEY_SET_VALUE, 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disposition)))
	if rc != 0 || disposition != 1 {
		t.Fatal("test key not created", rc)
	}
	t.Cleanup(func() {
		windows.RegCloseKey(h)
		if rc, _, _ := dll.NewProc("RegDeleteKeyW").Call(uintptr(windows.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(name))); rc != 0 {
			t.Error("test key cleanup failed", rc)
		}
	})
	return id, sandboxProxy{&registry{key: h}}
}

func openSandbox(id string) (sandboxProxy, error) {
	name, e := sandboxKey(id)
	if e != nil {
		return sandboxProxy{}, e
	}
	var h windows.Handle
	e = windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, name, 0, windows.KEY_QUERY_VALUE|windows.KEY_SET_VALUE, &h)
	return sandboxProxy{&registry{key: h}}, e
}

func proxyTestCommand(id, role string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestProxyGuardProcess$", "--", role, id)
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	return cmd
}

func TestProxyGuardProcess(t *testing.T) {
	args := os.Args
	if len(args) < 5 || args[len(args)-3] != "--" {
		return
	}
	id, role := args[len(args)-1], args[len(args)-2]
	r, e := openSandbox(id)
	if e != nil {
		t.Fatal(e)
	}
	defer windows.RegCloseKey(r.key)
	switch role {
	case "watch":
		if e := watchOwner(os.Stdin, os.Stdout, func(token string) error {
			e := rollbackOwned(r, token)
			// Acknowledge completion without altering the pending journal.
			result := "restored"
			if errors.Is(e, ErrProxyExternal) {
				result = "external"
			} else if e != nil {
				result = "failed"
			}
			return r.set("TestOutcome", &result)
		}); e != nil {
			t.Fatal(e)
		}
	case "parent":
		_, e := guardedProxy(r, "127.0.0.1:12080", proxyTestCommand(id, "watch"), func() { os.Exit(9) })
		if e != nil {
			t.Fatal(e)
		}
		fmt.Print("A")
		time.Sleep(25 * time.Second)
	default:
		t.Fatal("unexpected role")
	}
}

func TestProxyCrashRecovery(t *testing.T) {
	for _, mode := range []string{"absent", "disabled", "external", "other-session"} {
		t.Run(mode, func(t *testing.T) {
			id, s := newSandbox(t)
			previous, off := "原配置.invalid:80", "0"
			if mode != "absent" {
				if s.set("ProxyServer", &previous) != nil || s.set("ProxyEnable", &off) != nil {
					t.Fatal("seed")
				}
			}
			cmd := proxyTestCommand(id, "parent")
			out, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			timeout := time.AfterFunc(15*time.Second, func() { cmd.Process.Kill() })
			defer timeout.Stop()
			var b [1]byte
			if _, err := io.ReadFull(out, b[:]); err != nil || b[0] != 'A' {
				t.Fatal("no activation", err)
			}
			check := func(key, want string) {
				v, e := s.get(key)
				if e != nil || v == nil && want != "" || v != nil && (want == "" || *v != want) {
					t.Fatalf("unexpected %s", key)
				}
			}
			check("ProxyServer", "127.0.0.1:12080")
			check("ProxyEnable", "1")
			newServer := "localhost:9981"
			if mode == "external" && s.set("ProxyServer", &newServer) != nil {
				t.Fatal("replace")
			}
			if mode == "other-session" {
				raw, _ := s.get(journal)
				if raw == nil {
					t.Fatal("missing recovery record")
				}
				next := strings.Replace(*raw, "\"Owner\":\"", "\"Owner\":\"other-", 1)
				if next == *raw || s.set(journal, &next) != nil {
					t.Fatal("replace owner")
				}
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if cmd.Wait() == nil {
				t.Fatal("test process exited normally")
			}
			for deadline := time.Now().Add(10 * time.Second); ; {
				v, e := s.get("TestOutcome")
				if e != nil || time.Now().After(deadline) {
					t.Fatal("watch did not complete", e)
				}
				if v != nil {
					break
				}
				time.Sleep(30 * time.Millisecond)
			}
			if mode == "external" || mode == "other-session" {
				check("TestOutcome", "external")
				if mode == "external" {
					check("ProxyServer", newServer)
					check(journal, "")
				} else {
					check("ProxyServer", "127.0.0.1:12080")
				}
				check("ProxyEnable", "1")
				return
			}
			check("TestOutcome", "restored")
			check(journal, "")
			if mode == "absent" {
				check("ProxyEnable", "")
				check("ProxyServer", "")
			} else {
				check("ProxyEnable", off)
				check("ProxyServer", previous)
			}
		})
	}
}
func TestGuardNormalAndLost(t *testing.T) {
	for _, lost := range []bool{false, true} {
		id, s := newSandbox(t)
		cmd := proxyTestCommand(id, "watch")
		done := make(chan struct{})
		restore, e := guardedProxy(s, "127.0.0.1:12081", cmd, func() { close(done) })
		if e != nil {
			t.Fatal(e)
		}
		if lost {
			if e := cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			select {
			case <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("no cancellation")
			}
		}
		for range 2 {
			if e := restore(); errors.Is(e, ErrProxyGuard) != lost || !lost && e != nil {
				t.Fatal(e)
			}
		}
		for _, key := range []string{"ProxyServer", "ProxyEnable", journal, "TestOutcome"} {
			if v, e := s.get(key); e != nil || v != nil {
				t.Fatal(key, e)
			}
		}
	}
	var out bytes.Buffer
	if watchOwner(strings.NewReader("short"), &out, func(string) error { t.Fatal("unarmed watcher"); return nil }) == nil || out.Len() > 0 {
		t.Fatal("accepted truncated handshake")
	}
}

func TestWinInetSelection(t *testing.T) {
	const addr = "127.0.0.1:23456"
	a, _ := windows.UTF16PtrFromString(addr)
	if !winInetUsesProxy(3, a, addr) || winInetUsesProxy(3, a, "127.0.0.1:2345") || winInetUsesProxy(1, nil, addr) {
		t.Fatal("WinINet explicit/direct selection mismatched")
	}
}
