package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"norain.local/norain/internal/command"
)

const forceWarning = "将停止全部 Norain 节点，清除所有网卡的手动 DNS、本地 NRPT 规则和缓存并重置 Winsock。包括其他软件和用户设置，可能中断 VPN 或内网解析。请事先保存所需配置。保留静态 IP、网关和网络身份，操作后请重启电脑。"
const forceResult = "强制恢复网络（请重启电脑使 Winsock 重置生效）"

// Without -GpoName the NRPT cmdlets target local rules. Never reset the
// TCP/IP stack, change IP assignment, or remove default gateways.
const forceDNS = `
$ErrorActionPreference='Stop'
$failures=@()
try {
 $indices=@(Get-DnsClientServerAddress | Select-Object -ExpandProperty InterfaceIndex -Unique)
 foreach($index in $indices){
  try{ Set-DnsClientServerAddress -InterfaceIndex $index -ResetServerAddresses }
  catch{ $failures+="DNS interface $index $_" }
 }
} catch{ $failures+="DNS enumeration $_" }
try{
 foreach($rule in @(Get-DnsClientNrptRule)){
  try{ Remove-DnsClientNrptRule -Name $rule.Name -Force }
  catch{ $failures+="NRPT $($rule.Name) $_" }
 }
 if(@(Get-DnsClientNrptRule).Count){$failures+='Local NRPT rules remain'}
} catch{ $failures+="NRPT enumeration $_" }
try{ Clear-DnsClientCache } catch{ $failures+="DNS cache $_" }
if($failures.Count){throw ($failures -join ' | ')}
`

func resetWindowsNetwork(run func(string, ...string) error) error {
	dns := run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", forceDNS)
	return errors.Join(dns, run("netsh.exe", "winsock", "reset"))
}

// Snapshot the file itself as well as its contents. Do not follow links,
// trust fields in a damaged journal, or consume a later capture's record.
func dnsJournalSnapshot(path string) (os.FileInfo, [32]byte, error) {
	var digest [32]byte
	info, err := os.Lstat(path)
	if err != nil {
		return nil, digest, err
	}
	if !info.Mode().IsRegular() {
		return nil, digest, errors.New("DNS 记录不是普通文件，已保留")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, digest, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, digest, errors.New("DNS 记录已被替换")
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, opened.Size())); e != nil || n != opened.Size() {
		return nil, digest, errors.New("无法完整读取 DNS 记录")
	}
	copy(digest[:], h.Sum(nil))
	return opened, digest, nil
}

func (d profile) stageForcedDNS() (func() error, error) {
	path := d.path("dns-lease.json")
	original, digest, err := dnsJournalSnapshot(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return func() error {
		current, sum, err := dnsJournalSnapshot(path)
		if err != nil || !os.SameFile(original, current) || sum != digest || !original.ModTime().Equal(current.ModTime()) {
			return errors.New("重置期间 DNS 记录发生变化，请核对原配置")
		}
		dir, err := os.MkdirTemp(string(d), "dns-recovery-")
		if err != nil {
			return err
		}
		if err := os.Rename(path, filepath.Join(dir, "dns-lease.json")); err != nil {
			_ = os.Remove(dir)
			return err
		}
		fmt.Println("原 DNS 记录已隔离至", dir)
		return syncPoint(string(d))
	}, nil
}

func resetHostDNS() error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	return resetWindowsNetwork(func(name string, args ...string) error {
		path := filepath.Join(system, name)
		if name == "powershell.exe" {
			path = filepath.Join(system, "WindowsPowerShell", "v1.0", name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		out, err := command.Quiet(exec.CommandContext(ctx, path, args...)).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s 网络初始化失败: %w %s", name, err, out)
		}
		return nil
	})
}
