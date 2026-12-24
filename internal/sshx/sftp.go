package sshx

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"norain.local/norain/internal/transfer"
)

// Minimal RFC SFTP v3 server strictly rooted inside rootDir (zero path escape).
const (
	sftpInit     = 1
	sftpVersion  = 2
	sftpOpen     = 3
	sftpClose    = 4
	sftpRead     = 5
	sftpWrite    = 6
	sftpLstat    = 7
	sftpOpendir  = 11
	sftpReaddir  = 12
	sftpRemove   = 13
	sftpMkdir    = 14
	sftpRealpath = 16
	sftpStat     = 17

	sftpStatus = 101
	sftpHandle = 102
	sftpData   = 103
	sftpName   = 104
	sftpAttrs  = 105

	statusOK        = 0
	statusEOF       = 1
	statusNoSuch    = 2
	statusPermDeny  = 3
	statusFailure   = 4
	statusBadMsg    = 5
	statusNoSupport = 8

	sftpFlagRead   = 0x00000001
	sftpFlagWrite  = 0x00000002
	sftpFlagAppend = 0x00000004
	sftpFlagCreate = 0x00000008
	sftpFlagTrunc  = 0x00000010
	sftpFlagExcl   = 0x00000020
)

type sftpOpenFile struct {
	file   *os.File
	append bool
}

type sftpReader struct {
	b []byte
}

func (r *sftpReader) u32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b[:4])
	r.b = r.b[4:]
	return v, true
}

func (r *sftpReader) u64() (uint64, bool) {
	if len(r.b) < 8 {
		return 0, false
	}
	v := binary.BigEndian.Uint64(r.b[:8])
	r.b = r.b[8:]
	return v, true
}

func (r *sftpReader) str() (string, bool) {
	n, ok := r.u32()
	if !ok || int(n) > len(r.b) {
		return "", false
	}
	s := string(r.b[:n])
	r.b = r.b[n:]
	return s, true
}

func (r *sftpReader) bytes() ([]byte, bool) {
	n, ok := r.u32()
	if !ok || int(n) > len(r.b) {
		return nil, false
	}
	d := r.b[:n]
	r.b = r.b[n:]
	return d, true
}

func writeSFTPPacket(w io.Writer, typ byte, payload []byte) error {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(1+len(payload)))
	hdr[4] = typ
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func appendU32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }
func appendU64(b []byte, v uint64) []byte { return binary.BigEndian.AppendUint64(b, v) }
func appendStr(b []byte, s string) []byte {
	b = appendU32(b, uint32(len(s)))
	return append(b, s...)
}

func sendStatus(w io.Writer, reqID, code uint32, msg string) {
	p := appendU32(nil, reqID)
	p = appendU32(p, code)
	p = appendStr(p, msg)
	p = appendStr(p, "en")
	_ = writeSFTPPacket(w, sftpStatus, p)
}

func encodeAttrs(info os.FileInfo) []byte {
	// flags: SIZE (0x1) | PERMISSIONS (0x4)
	p := appendU32(nil, 0x05)
	p = appendU64(p, uint64(info.Size()))
	mode := uint32(info.Mode().Perm())
	if info.IsDir() {
		mode |= 0040000
	} else {
		mode |= 0100000
	}
	return appendU32(p, mode)
}

func resolveRootedWithVirtual(root, rel string) (string, string, error) {
	if strings.ContainsRune(rel, '\x00') || strings.Contains(rel, ":") {
		return "", "", errors.New("PATH_ESCAPE")
	}
	norm := strings.ReplaceAll(rel, "\\", "/")
	trimmed := strings.TrimLeft(norm, "/")
	if trimmed == "" || trimmed == "." {
		abs, err := filepath.Abs(root)
		if err != nil {
			return "", "", err
		}
		return abs, "/", nil
	}
	cleaned := path.Clean(trimmed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", "", errors.New("PATH_ESCAPE")
	}
	if cleaned == "." {
		abs, err := filepath.Abs(root)
		if err != nil {
			return "", "", err
		}
		return abs, "/", nil
	}
	full, err := transfer.SafePath(root, cleaned)
	if err != nil {
		return "", "", err
	}
	return full, "/" + cleaned, nil
}

func resolveRooted(root, rel string) (string, error) {
	full, _, err := resolveRootedWithVirtual(root, rel)
	return full, err
}

// ServeSFTP serves an RFC SFTP v3 subsystem strictly rooted in rootDir.
func ServeSFTP(rw io.ReadWriteCloser, rootDir string) {
	defer rw.Close()
	_ = os.MkdirAll(rootDir, 0700)

	var mu sync.Mutex
	files := map[string]*sftpOpenFile{}
	dirs := map[string][]os.DirEntry{}
	var nextH uint32
	defer func() {
		mu.Lock()
		for _, f := range files {
			_ = f.file.Close()
		}
		mu.Unlock()
	}()

	var hdr [4]byte
	for {
		if _, err := io.ReadFull(rw, hdr[:]); err != nil {
			return
		}
		pktLen := binary.BigEndian.Uint32(hdr[:])
		if pktLen == 0 || pktLen > 262144 {
			return
		}
		pkt := make([]byte, pktLen)
		if _, err := io.ReadFull(rw, pkt); err != nil {
			return
		}
		typ := pkt[0]
		r := &sftpReader{b: pkt[1:]}
		if typ == sftpInit {
			_ = writeSFTPPacket(rw, sftpVersion, appendU32(nil, 3))
			continue
		}
		reqID, ok := r.u32()
		if !ok {
			return
		}
		switch typ {
		case sftpRealpath:
			reqPath, ok := r.str()
			if !ok {
				sendStatus(rw, reqID, statusBadMsg, "bad path")
				continue
			}
			full, virt, err := resolveRootedWithVirtual(rootDir, reqPath)
			if err != nil {
				sendStatus(rw, reqID, statusPermDeny, err.Error())
				continue
			}
			p := appendU32(nil, reqID)
			p = appendU32(p, 1)
			p = appendStr(p, virt)
			if info, statErr := os.Stat(full); statErr == nil {
				p = appendStr(p, virt)
				p = append(p, encodeAttrs(info)...)
			} else {
				p = appendStr(p, virt)
				p = appendU32(p, 0)
			}
			_ = writeSFTPPacket(rw, sftpName, p)
		case sftpStat, sftpLstat:
			rel, ok := r.str()
			if !ok {
				sendStatus(rw, reqID, statusBadMsg, "bad path")
				continue
			}
			full, err := resolveRooted(rootDir, rel)
			if err != nil {
				sendStatus(rw, reqID, statusPermDeny, err.Error())
				continue
			}
			info, err := os.Stat(full)
			if err != nil {
				sendStatus(rw, reqID, statusNoSuch, "not found")
				continue
			}
			p := appendU32(nil, reqID)
			p = append(p, encodeAttrs(info)...)
			_ = writeSFTPPacket(rw, sftpAttrs, p)
		case sftpOpen:
			rel, ok1 := r.str()
			pflags, ok2 := r.u32()
			if !ok1 || !ok2 {
				sendStatus(rw, reqID, statusBadMsg, "bad open")
				continue
			}
			full, err := resolveRooted(rootDir, rel)
			if err != nil {
				sendStatus(rw, reqID, statusPermDeny, err.Error())
				continue
			}
			var flag int
			wantWrite := pflags&(sftpFlagWrite|sftpFlagAppend) != 0
			wantRead := pflags&sftpFlagRead != 0
			if wantWrite {
				if wantRead {
					flag = os.O_RDWR
				} else {
					flag = os.O_WRONLY
				}
			} else {
				flag = os.O_RDONLY
			}
			appendMode := pflags&sftpFlagAppend != 0
			if appendMode {
				flag |= os.O_APPEND
			}
			if pflags&sftpFlagCreate != 0 {
				flag |= os.O_CREATE
			}
			if pflags&sftpFlagTrunc != 0 {
				flag |= os.O_TRUNC
			}
			if pflags&sftpFlagExcl != 0 {
				flag |= os.O_EXCL
			}
			f, err := os.OpenFile(full, flag, 0600)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					sendStatus(rw, reqID, statusNoSuch, err.Error())
				} else {
					sendStatus(rw, reqID, statusFailure, err.Error())
				}
				continue
			}
			mu.Lock()
			nextH++
			hid := "f" + string(rune('0'+nextH%10)) + string(appendU32(nil, nextH))
			files[hid] = &sftpOpenFile{file: f, append: appendMode}
			mu.Unlock()
			p := appendU32(nil, reqID)
			p = appendStr(p, hid)
			_ = writeSFTPPacket(rw, sftpHandle, p)
		case sftpRead:
			hid, ok1 := r.str()
			off, ok2 := r.u64()
			ln, ok3 := r.u32()
			if !ok1 || !ok2 || !ok3 || ln > 65536 {
				sendStatus(rw, reqID, statusBadMsg, "bad read")
				continue
			}
			mu.Lock()
			f := files[hid]
			mu.Unlock()
			if f == nil {
				sendStatus(rw, reqID, statusFailure, "bad handle")
				continue
			}
			buf := make([]byte, ln)
			n, err := f.file.ReadAt(buf, int64(off))
			if n > 0 {
				p := appendU32(nil, reqID)
				p = appendStr(p, string(buf[:n]))
				_ = writeSFTPPacket(rw, sftpData, p)
			} else if err == io.EOF {
				sendStatus(rw, reqID, statusEOF, "eof")
			} else {
				sendStatus(rw, reqID, statusFailure, err.Error())
			}
		case sftpWrite:
			hid, ok1 := r.str()
			off, ok2 := r.u64()
			data, ok3 := r.bytes()
			if !ok1 || !ok2 || !ok3 {
				sendStatus(rw, reqID, statusBadMsg, "bad write")
				continue
			}
			mu.Lock()
			f := files[hid]
			mu.Unlock()
			if f == nil {
				sendStatus(rw, reqID, statusFailure, "bad handle")
				continue
			}
			var wErr error
			if f.append {
				_, wErr = f.file.Write(data)
			} else {
				_, wErr = f.file.WriteAt(data, int64(off))
			}
			if wErr != nil {
				sendStatus(rw, reqID, statusFailure, wErr.Error())
				continue
			}
			sendStatus(rw, reqID, statusOK, "ok")
		case sftpOpendir:
			rel, ok := r.str()
			if !ok {
				sendStatus(rw, reqID, statusBadMsg, "bad dir")
				continue
			}
			full, err := resolveRooted(rootDir, rel)
			if err != nil {
				sendStatus(rw, reqID, statusPermDeny, err.Error())
				continue
			}
			entries, err := os.ReadDir(full)
			if err != nil {
				sendStatus(rw, reqID, statusNoSuch, err.Error())
				continue
			}
			mu.Lock()
			nextH++
			hid := "d" + string(appendU32(nil, nextH))
			dirs[hid] = entries
			mu.Unlock()
			p := appendU32(nil, reqID)
			p = appendStr(p, hid)
			_ = writeSFTPPacket(rw, sftpHandle, p)
		case sftpReaddir:
			hid, ok := r.str()
			if !ok {
				sendStatus(rw, reqID, statusBadMsg, "bad readdir")
				continue
			}
			mu.Lock()
			entries, exists := dirs[hid]
			if exists {
				dirs[hid] = nil
			}
			mu.Unlock()
			if !exists || len(entries) == 0 {
				sendStatus(rw, reqID, statusEOF, "eof")
				continue
			}
			p := appendU32(nil, reqID)
			p = appendU32(p, uint32(len(entries)))
			for _, e := range entries {
				info, err := e.Info()
				if err != nil {
					continue
				}
				p = appendStr(p, e.Name())
				p = appendStr(p, e.Name())
				p = append(p, encodeAttrs(info)...)
			}
			_ = writeSFTPPacket(rw, sftpName, p)
		case sftpClose:
			hid, _ := r.str()
			mu.Lock()
			if f, ok := files[hid]; ok {
				_ = f.file.Close()
				delete(files, hid)
			}
			delete(dirs, hid)
			mu.Unlock()
			sendStatus(rw, reqID, statusOK, "ok")
		case sftpMkdir:
			rel, ok := r.str()
			if !ok {
				sendStatus(rw, reqID, statusBadMsg, "bad mkdir")
				continue
			}
			full, err := resolveRooted(rootDir, rel)
			if err != nil {
				sendStatus(rw, reqID, statusPermDeny, err.Error())
				continue
			}
			if err := os.MkdirAll(full, 0700); err != nil {
				sendStatus(rw, reqID, statusFailure, err.Error())
				continue
			}
			sendStatus(rw, reqID, statusOK, "ok")
		case sftpRemove:
			rel, ok := r.str()
			if !ok {
				sendStatus(rw, reqID, statusBadMsg, "bad remove")
				continue
			}
			full, err := resolveRooted(rootDir, rel)
			if err != nil {
				sendStatus(rw, reqID, statusPermDeny, err.Error())
				continue
			}
			if err := os.Remove(full); err != nil {
				sendStatus(rw, reqID, statusFailure, err.Error())
				continue
			}
			sendStatus(rw, reqID, statusOK, "ok")
		default:
			sendStatus(rw, reqID, statusNoSupport, "unsupported")
		}
	}
}
