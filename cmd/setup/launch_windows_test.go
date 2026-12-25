//go:build norain_settings && windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLoginFixture(t *testing.T, home, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, name), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkLogin(t *testing.T, p loginPlan, want string) {
	t.Helper()
	err := validateLogin(p)
	if want == "" {
		if err != nil {
			t.Fatalf("unexpected login rejection: %v", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected error containing %q, got %v", want, err)
	}
}

func TestLoginProgramAndModules(t *testing.T) {
	home := t.TempDir()
	p := loginPlan{Binary: "norain.exe", Home: home}
	checkLogin(t, p, "")
	p.Binary = "other.exe"
	checkLogin(t, p, "程序")
	p.Binary = "norain-server.exe"
	checkLogin(t, p, "GUI 模块")
	p.Quiet = true
	checkLogin(t, p, "静默登录")
	p.Quiet = false
	writeLoginFixture(t, home, "modules.json", `{"gui":true}`)
	checkLogin(t, p, "")
	p.Binary = "norains.exe"
	writeLoginFixture(t, home, "modules.json", "null")
	checkLogin(t, p, "")
	writeLoginFixture(t, home, "modules.json", `{"gui":false}`)
	checkLogin(t, p, "GUI 模块")
	p.Proxy, p.Quiet, p.Port, p.Allow = true, true, "8080", "example.org:443"
	checkLogin(t, p, "")
	writeLoginFixture(t, home, "modules.json", `{"proxy":false}`)
	checkLogin(t, p, "已停用")
	for _, data := range []string{"{", "{}" + strings.Repeat(" ", 64<<10)} {
		writeLoginFixture(t, home, "modules.json", data)
		checkLogin(t, p, "无法读取")
	}
	p.Home = filepath.Join(home, "missing")
	checkLogin(t, p, "已有")
	p.Home = filepath.Join(home, "modules.json")
	checkLogin(t, p, "已有")
	p.Home = "relative"
	checkLogin(t, p, "绝对目录")
}

func TestLoginDefaultProxyHome(t *testing.T) {
	base := t.TempDir()
	t.Setenv("LocalAppData", base)
	p := loginPlan{Binary: "norain-server.exe", Proxy: true, Quiet: true, Port: "8080", Allow: "example.org:443"}
	home, err := loginHome(p)
	if err != nil || home != filepath.Join(base, "Norain", "proxy") {
		t.Fatalf("unexpected home %q, error %v", home, err)
	}
	checkLogin(t, p, "")
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Fatalf("expected no directory after validation, got %v", err)
	}
}

func TestLoginProxyInputs(t *testing.T) {
	for _, port := range []string{"", "0", "01", "+80", " 80", "65536"} {
		if loginPort(port) {
			t.Errorf("accepted port %q", port)
		}
	}
	for _, target := range []string{"example.org:1", "127.0.0.1:65535", "[::1]:443", "192.168.1.1:8080"} {
		if !loginProxyTarget(target, "8080") {
			t.Errorf("rejected %q", target)
		}
	}
	for _, target := range []string{
		"127.0.0.1:8080", "[::1]:8080", "LOCALHOST:8080", "0.0.0.0:443", "[::]:443",
		"*.example.org:443", "user@example.org:443", "example.org:443,other:80",
		"bad..name:443", "example.org:0", "example.org:0443", "999.999.999.999:443",
	} {
		if loginProxyTarget(target, "8080") {
			t.Errorf("accepted %q", target)
		}
	}
}

func TestLoginMesh(t *testing.T) {
	home := t.TempDir()
	p := loginPlan{Binary: "norain.exe", Mesh: true, Peer: "S1@localhost:4567"}
	checkLogin(t, p, "客户端身份")
	p.Home = home
	checkLogin(t, p, "identity.json")
	const network = `"network":"0123456789abcdef0123456789abcdef"`
	for _, fields := range []string{`"device":"S1"`, `"device":"C1","role":"server"`, `"device":"C1","role":"unknown"`} {
		writeLoginFixture(t, home, "identity.json", "{"+network+","+fields+"}")
		checkLogin(t, p, "只有客户端")
	}
	writeLoginFixture(t, home, "identity.json", "{"+network+`,"device":"C1"}`)
	// Only metadata is checked. No real certificate or key is needed.
	for _, name := range []string{"ca.crt", "device.crt", "device.key"} {
		checkLogin(t, p, "不完整")
		writeLoginFixture(t, home, name, "placeholder")
	}
	checkLogin(t, p, "")
	p.Binary = "norain-server.exe"
	checkLogin(t, p, "客户端身份")
	p.Binary = "norains.exe"
	for _, tc := range []struct{ bind, peer, want string }{
		{"::1", "S1@[::1]:4567", ""},
		{"192.168.1.2", "S1@192.168.1.3:4567", ""},
		{"fd00::1", "S1@[fd00::2]:4567", ""},
		{"", "C1@127.0.0.1:4567", "对端格式"},
		{"", "S1@localhost:00", "对端格式"},
		{"", "S1@192.168.1.3:4567", "对端格式"},
		{"", "S1@[::1]:4567", "对端格式"},
		{"", "S1@[::ffff:127.0.0.1]:4567", "对端格式"},
		{"", "S1@203.0.113.1:4567", "对端格式"},
		{"0.0.0.0", "S1@localhost:4567", "对端格式"},
	} {
		t.Run(tc.bind+"-"+tc.peer, func(t *testing.T) {
			next := p
			next.Bind, next.Peer = tc.bind, tc.peer
			checkLogin(t, next, tc.want)
		})
	}
	writeLoginFixture(t, home, "modules.json", `{"mesh":false}`)
	checkLogin(t, p, "已停用")
}
