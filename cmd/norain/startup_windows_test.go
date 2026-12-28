package main

import (
	"crypto/rand"
	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
	"testing"
)

func TestLoginSettings(t *testing.T) {
	dir := t.TempDir()
	gui := filepath.Join(dir, "Norain-Desktop.exe")
	if e := os.WriteFile(gui, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	key := `Software\NorainTest-` + rand.Text()
	defer registry.DeleteKey(registry.CURRENT_USER, key)
	d := profile(filepath.Join(dir, "中文 folder"))
	for _, tt := range [][2]string{{"status", "off"}, {"on", "on"}, {"status", "on"}, {"off", "off"}, {"status", "off"}} {
		result, err := d.startupSetting(tt[0], gui, key)
		if err != nil || result != tt[1] {
			t.Fatal(tt, result, err)
		}
	}
}
