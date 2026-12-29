//go:build !powerguest

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

// Read only the raw file created by disk(). No fsck or access through the
// guest's page cache. The fixture has one block group, with small directories.
func rawTrace(phase string) bool {
	f, err := os.Open("lab.raw")
	if err != nil {
		fmt.Println("TRACE", phase, err)
		return false
	}
	defer f.Close()
	const bs = 4096
	get := func(off, n int) []byte {
		v := make([]byte, n)
		_, err := f.ReadAt(v, int64(off))
		must(err)
		return v
	}
	u32 := func(v []byte) int { return int(binary.LittleEndian.Uint32(v)) }
	u16 := func(v []byte) int { return int(binary.LittleEndian.Uint16(v)) }
	inode := func(n int) []byte { return get(4*bs+(n-1)*128, 128) }
	valid := true
	walk := func(n int, emit func(string, int)) {
		dir := inode(n)
		if u32(dir[4:]) != bs || u32(dir[40:]) >= 32768 {
			fmt.Printf("RAW %s invalid directory ino=%d size=%d block=%d\n", phase, n, u32(dir[4:]), u32(dir[40:]))
			valid = false
			return
		}
		b := get(u32(dir[40:])*bs, bs)
		for len(b) >= 8 {
			rec := u16(b[4:])
			if rec < 8 || rec > len(b) || int(b[6])+8 > rec || u32(b) > 2048 {
				fmt.Printf("RAW %s invalid directory record ino=%d offset=%d\n", phase, n, bs-len(b))
				valid = false
				return
			}
			if num := u32(b); num > 0 {
				emit(string(b[8:8+int(b[6])]), num)
			}
			b = b[rec:]
		}
	}
	var conf, app int
	walk(2, func(name string, n int) {
		if name == "config" {
			conf = n
		}
		if name == "app" {
			app = n
		}
	})
	if conf == 0 {
		fmt.Println("RAW", phase, "missing profile directory")
		return false
	}
	bits := get(3*bs, bs)
	type record struct{ ino, links int }
	records := map[string]record{}
	var stage string
	printInode := func(name string, n int) {
		i := inode(n)
		allocated := bits[(n-1)/8] >> ((n - 1) % 8) & 1
		mode, links, dtime := u16(i), u16(i[26:]), u32(i[20:])
		fmt.Printf("RAW %s name=%s ino=%d mode=%06o links=%d dtime=%d bitmap=%d\n", phase, name, n, mode, links, dtime, allocated)
		if allocated != 1 || dtime != 0 || links == 0 || (mode&0170000 != 0040000 && mode&0170000 != 0100000) {
			valid = false
		}
		records[name] = record{n, links}
	}
	printInode("config", conf)
	walk(conf, func(name string, n int) {
		if name != "." && name != ".." {
			printInode(name, n)
		}
	})
	if app != 0 {
		walk(app, func(name string, n int) {
			if name == "norain3" {
				printInode(name, n)
			}
			if !strings.HasPrefix(name, ".install-") {
				return
			}
			stage = name
			walk(n, func(entry string, ino int) {
				if entry == "norain3" {
					printInode("staged/norain3", ino)
				}
				if entry == "check-core" || entry == "journal.json" {
					printInode(entry, ino)
				}
				if entry == "previous" {
					walk(ino, func(file string, prev int) {
						if file == "norain3" {
							printInode("previous/norain3", prev)
						}
					})
				}
			})
		})
	}
	if phase == "switching-exit" || phase == "starting-exit" || phase == "restoring-exit" || phase == "locked-exit" || phase == "stopping-exit" {
		lock := records["write.lock"]
		core := records["norain3"]
		backup := records["previous/norain3"]
		helper := records["check-core"]
		sameCore := core.ino == helper.ino
		locksOK := lock.links == 2 && lock == records[".norain-lock-"+stage]
		if phase == "starting-exit" || phase == "stopping-exit" {
			locksOK = lock.ino == 0 && records[".norain-lock-"+stage].ino == 0
		}
		filesOK := backup.links == 1 && backup.ino != core.ino &&
			(sameCore && core.links == 2 || !sameCore && core.links == 1 && helper.links == 1)
		if phase == "locked-exit" || phase == "stopping-exit" {
			filesOK = !sameCore && core.links == 1 && backup.ino == 0 && helper.links == 2 && helper == records["staged/norain3"]
		}
		coreLock := records["core.lock"]
		valid = valid && stage != "" && records["journal.json"].links == 1 && locksOK &&
			records["node-errors.log"].links == 1 && records["device.key"].links == 1 && records["network.nri"].links == 1 &&
			(coreLock.links == 1 || phase == "stopping-exit" && coreLock.ino == 0) && filesOK
		fmt.Printf("DISK_AFTER_CUT phase=%s profile_and_core_metadata_consistent=%t\n", phase, valid)
	}
	return valid
}

// A minimal single block group ext2 filesystem. Only used on a new private
// file, never on a host block device or an existing virtual disk.
func disk() {
	const bs, blocks, inodes = 4096, 32768, 2048
	const root = 4 + inodes*128/bs // superblock, descriptors, two bitmaps, inode table
	data := make([]byte, (root+1)*bs)
	u16 := func(at, n int) { binary.LittleEndian.PutUint16(data[at:], uint16(n)) }
	u32 := func(at, n int) { binary.LittleEndian.PutUint32(data[at:], uint32(n)) }
	const s = 1024
	for i, n := range []int{inodes, blocks, 0, blocks - root - 1, inodes - 10, 0, 2, 2, blocks, blocks, inodes} {
		u32(s+4*i, n)
	}
	u16(s+54, 0xffff)
	u16(s+56, 0xef53)
	u16(s+58, 1)
	u16(s+60, 1)
	u32(s+84, 11)
	u16(s+88, 128)
	u32(bs, 2)
	u32(bs+4, 3)
	u32(bs+8, 4)
	u16(bs+12, blocks-root-1)
	u16(bs+14, inodes-10)
	u16(bs+16, 1)
	for b := 0; b <= root; b++ {
		data[2*bs+b/8] |= 1 << (b % 8)
	}
	for i := 0; i < bs*8; i++ {
		if i < 10 || i >= inodes {
			data[3*bs+i/8] |= 1 << (i % 8)
		}
	}
	const inode = 4*bs + 128
	u16(inode, 040755)
	u32(inode+4, bs)
	u16(inode+26, 2)
	u32(inode+28, bs/512)
	u32(inode+40, root)
	const d = root * bs
	u32(d, 2)
	u16(d+4, 12)
	u16(d+6, 1)
	data[d+8] = '.'
	u32(d+12, 2)
	u16(d+16, bs-12)
	u16(d+18, 2)
	copy(data[d+20:], "..")
	f, err := os.OpenFile("lab.raw", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	must(f.Truncate(bs * blocks))
	_, err = f.Write(data)
	must(err)
	must(f.Sync())
	must(f.Close())
}
