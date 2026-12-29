//go:build !powerguest

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

// Pin the assumptions of the read-only diagnostic parser independently of
// QEMU. A fresh fixture must not contain any previously deleted user inode.
func TestPrivateVolume(t *testing.T) {
	t.Chdir(t.TempDir())
	disk()
	f, e := os.Open("lab.raw")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || st.Size() != 128<<20 {
		t.Fatal("unexpected virtual disk size", e)
	}
	const block = 4096
	b := make([]byte, 69*block)
	if _, e = f.ReadAt(b, 0); e != nil {
		t.Fatal(e)
	}
	u16 := func(at int) int { return int(binary.LittleEndian.Uint16(b[at:])) }
	u32 := func(at int) int { return int(binary.LittleEndian.Uint32(b[at:])) }
	if u16(1024+56) != 0xef53 || u32(1024) != 2048 || u32(1028) != 32768 || u32(1048) != 2 || u16(1024+88) != 128 {
		t.Fatal("unexpected superblock geometry")
	}
	if u32(block) != 2 || u32(block+4) != 3 || u32(block+8) != 4 || u16(block+12) != 32768-69 || u16(block+14) != 2048-10 {
		t.Fatal("group descriptor and bitmap geometry disagree")
	}
	for i := 0; i < block*8; i++ {
		used := func(base int) bool { return b[base*block+i/8]&(1<<(i%8)) != 0 }
		if used(2) != (i < 69) || used(3) != (i < 10 || i >= 2048) {
			t.Fatalf("incorrect allocation at bit %d", i)
		}
	}
	for _, v := range b[4*block+10*128 : 68*block] {
		if v != 0 {
			t.Fatal("stale unallocated inode")
		}
	}
}

func TestRefusesExistingDisk(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("lab.raw", []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		err, ok := recover().(error)
		if !ok || !errors.Is(err, os.ErrExist) {
			t.Fatal("expected exclusive file creation", err)
		}
		if b, e := os.ReadFile("lab.raw"); e != nil || string(b) != "untouched" {
			t.Fatal("modified existing file", e)
		}
	}()
	disk()
}
