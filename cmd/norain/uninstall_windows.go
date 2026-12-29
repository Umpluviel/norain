package main

import (
	"errors"
	"golang.org/x/sys/windows/registry"
	"norain.local/norain/internal/command"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const productKey = `Software\Norain\3`

// The installed CLI cannot unlink its own running image on Windows.
// The helper gets one literal filename and the previously verified digest.
func removeAfterExit(file, digest string) error {
	const script = `$ErrorActionPreference='Stop'
 $p=Get-Process -Id ([int]$env:NORAIN_EXIT_PID) -ErrorAction SilentlyContinue
 if($p -and !$p.WaitForExit(30000)){exit 1}
 $file=$env:NORAIN_EXIT_FILE
 $item=Get-Item -LiteralPath $file -Force
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Name -ne 'norain3.exe'){exit 1}
 if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $env:NORAIN_EXIT_HASH){exit 1}
 Remove-Item -LiteralPath $file
 try{[IO.Directory]::Delete($item.Directory.FullName,$false)}catch{}`
	cmd := command.Quiet(exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script))
	cmd.Env = append(os.Environ(), "NORAIN_EXIT_PID="+strconv.Itoa(os.Getpid()), "NORAIN_EXIT_FILE="+file, "NORAIN_EXIT_HASH="+digest)
	if e := cmd.Start(); e != nil {
		return e
	}
	return cmd.Process.Release()
}

const removalKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\Norain3`

func (d profile) removeIntegrations(dir string) error {
	k, e := registry.OpenKey(registry.CURRENT_USER, productKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	base, _, _ := k.GetStringValue("Directory")
	folder, _, _ := k.GetStringValue("Profile")
	if !strings.EqualFold(base, dir) || !strings.EqualFold(folder, string(d)) {
		return errors.New("当前用户的安装记录不一致，未删除")
	}
	gui := filepath.Join(dir, "Norain-Desktop.exe")
	if _, e = d.startupSetting("off", gui, runPath); e != nil {
		return e
	}
	// Resolve the actual shortcut target and leave renamed or retargeted links.
	ps := `$ErrorActionPreference='Stop';$exe='` + strings.ReplaceAll(gui, "'", "''") + `'
 $sh=New-Object -ComObject WScript.Shell
 foreach($location in @('DesktopDirectory','Programs')){
   $folder=[Environment]::GetFolderPath($location)
   if(!$folder){continue}
   $file=Join-Path $folder 'Norain 3.lnk'
   if((Test-Path -LiteralPath $file -PathType Leaf) -and $sh.CreateShortcut($file).TargetPath -eq $exe){Remove-Item -LiteralPath $file -Force}
 }`
	if e = command.Quiet(exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps)).Run(); e != nil {
		return e
	}
	if owned, _, _ := k.GetStringValue("AddedPath"); strings.EqualFold(owned, dir) {
		env, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer env.Close()
		current, kind, err := env.GetStringValue("Path")
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		if err == nil {
			parts := strings.Split(current, ";")
			for i, s := range parts {
				if strings.EqualFold(s, dir) {
					value := strings.Join(append(parts[:i], parts[i+1:]...), ";")
					if kind == registry.EXPAND_SZ {
						err = env.SetExpandStringValue("Path", value)
					} else {
						err = env.SetStringValue("Path", value)
					}
					if err != nil {
						return err
					}
					break
				}
			}
		}
	}
	if u, err := registry.OpenKey(registry.CURRENT_USER, removalKey, registry.QUERY_VALUE|registry.SET_VALUE); err == nil {
		target, _, _ := u.GetStringValue("UninstallString")
		if strings.EqualFold(target, "\""+gui+"\" -uninstall") {
			for _, v := range []string{"DisplayName", "DisplayVersion", "DisplayIcon", "Publisher", "UninstallString"} {
				if err := u.DeleteValue(v); err != nil && !errors.Is(err, registry.ErrNotExist) {
					u.Close()
					return err
				}
			}
		}
		u.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	for _, v := range []string{"AddedPath", "Directory", "Profile"} {
		if e = k.DeleteValue(v); e != nil && !errors.Is(e, registry.ErrNotExist) {
			return e
		}
	}
	return nil
}
