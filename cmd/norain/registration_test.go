package main

import (
	"os"
	"testing"
)

func TestRegistrationRequestCollision(t *testing.T) {
	d := profile(t.TempDir())
	file := d.path("Guest.request")
	if err := os.WriteFile(file, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	request := func() error { return d.manage("request", []string{"-name", "Guest"}) }
	if request() == nil {
		t.Fatal("overwrote unrelated request")
	}
	if _, err := os.Stat(d.path("device.key")); !os.IsNotExist(err) {
		t.Fatal("left a partial registration")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := request(); err != nil {
			t.Fatal(err)
		}
	}
}
