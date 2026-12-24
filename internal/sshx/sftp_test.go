package sshx

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func readSFTPPacket(t *testing.T, r io.Reader) (byte, []byte) {
	t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read sftp header: %v", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	pkt := make([]byte, n)
	if _, err := io.ReadFull(r, pkt); err != nil {
		t.Fatalf("read sftp body: %v", err)
	}
	return pkt[0], pkt[1:]
}

func startTestSFTP(t *testing.T) (net.Conn, string) {
	t.Helper()
	root := t.TempDir()
	cli, srv := net.Pipe()
	go ServeSFTP(srv, root)
	t.Cleanup(func() { _ = cli.Close() })

	// Send INIT v3
	if err := writeSFTPPacket(cli, sftpInit, appendU32(nil, 3)); err != nil {
		t.Fatalf("send init: %v", err)
	}
	typ, payload := readSFTPPacket(t, cli)
	if typ != sftpVersion {
		t.Fatalf("expected VERSION packet, got %d", typ)
	}
	rr := &sftpReader{b: payload}
	ver, ok := rr.u32()
	if !ok || ver != 3 {
		t.Fatalf("expected sftp version 3, got %d (ok=%v)", ver, ok)
	}
	return cli, root
}

func TestSFTPRealpathSubdirectoriesAndTraversal(t *testing.T) {
	cli, root := startTestSFTP(t)
	if err := os.MkdirAll(filepath.Join(root, "sub", "dir"), 0700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		req  string
		want string
	}{
		{"", "/"},
		{"/", "/"},
		{".", "/"},
		{"sub/dir", "/sub/dir"},
		{"/sub/dir/", "/sub/dir"},
		{"/sub/./a/../dir", "/sub/dir"},
		{"sub/..", "/"},
	}
	for i, tc := range cases {
		reqID := uint32(i + 1)
		p := appendU32(nil, reqID)
		p = appendStr(p, tc.req)
		if err := writeSFTPPacket(cli, sftpRealpath, p); err != nil {
			t.Fatalf("write realpath %q: %v", tc.req, err)
		}
		typ, body := readSFTPPacket(t, cli)
		if typ != sftpName {
			t.Fatalf("realpath %q: expected NAME (%d), got %d", tc.req, sftpName, typ)
		}
		rr := &sftpReader{b: body}
		gotID, _ := rr.u32()
		count, _ := rr.u32()
		name, _ := rr.str()
		if gotID != reqID || count != 1 || name != tc.want {
			t.Fatalf("realpath %q: got id=%d count=%d name=%q, want %q", tc.req, gotID, count, name, tc.want)
		}
	}

	// Traversal attempts must be rejected with statusPermDeny
	escapes := []string{"../outside", "/../../etc/passwd", "sub/../../outside", "C:/Windows"}
	for i, esc := range escapes {
		reqID := uint32(100 + i)
		p := appendU32(nil, reqID)
		p = appendStr(p, esc)
		if err := writeSFTPPacket(cli, sftpRealpath, p); err != nil {
			t.Fatalf("write realpath escape %q: %v", esc, err)
		}
		typ, body := readSFTPPacket(t, cli)
		if typ != sftpStatus {
			t.Fatalf("realpath escape %q: expected STATUS, got %d", esc, typ)
		}
		rr := &sftpReader{b: body}
		_, _ = rr.u32()
		code, _ := rr.u32()
		if code != statusPermDeny {
			t.Fatalf("realpath escape %q: expected statusPermDeny (%d), got %d", esc, statusPermDeny, code)
		}
	}
}

func TestSFTPOpenAppendAndExcl(t *testing.T) {
	cli, root := startTestSFTP(t)

	// 1. OPEN with CREAT|EXCL on a new file succeeds
	openReq := func(reqID uint32, rel string, pflags uint32) (byte, []byte) {
		p := appendU32(nil, reqID)
		p = appendStr(p, rel)
		p = appendU32(p, pflags)
		p = appendU32(p, 0) // attrs flags = 0
		if err := writeSFTPPacket(cli, sftpOpen, p); err != nil {
			t.Fatalf("write open: %v", err)
		}
		return readSFTPPacket(t, cli)
	}

	typ, body := openReq(1, "exclusive.txt", sftpFlagWrite|sftpFlagCreate|sftpFlagExcl)
	if typ != sftpHandle {
		t.Fatalf("expected HANDLE for new CREAT|EXCL file, got %d", typ)
	}
	rr := &sftpReader{b: body}
	_, _ = rr.u32()
	hid, _ := rr.str()

	// Write initial content
	wp := appendU32(nil, 2)
	wp = appendStr(wp, hid)
	wp = appendU64(wp, 0)
	wp = appendStr(wp, "hello ")
	if err := writeSFTPPacket(cli, sftpWrite, wp); err != nil {
		t.Fatal(err)
	}
	typ, body = readSFTPPacket(t, cli)
	if typ != sftpStatus {
		t.Fatalf("expected STATUS for write, got %d", typ)
	}
	rr = &sftpReader{b: body}
	_, _ = rr.u32()
	if code, _ := rr.u32(); code != statusOK {
		t.Fatalf("write failed with status %d", code)
	}

	// Close handle
	cp := appendU32(nil, 3)
	cp = appendStr(cp, hid)
	_ = writeSFTPPacket(cli, sftpClose, cp)
	_, _ = readSFTPPacket(t, cli)

	// 2. OPEN with CREAT|EXCL on existing file MUST fail
	typ, body = openReq(4, "exclusive.txt", sftpFlagWrite|sftpFlagCreate|sftpFlagExcl)
	if typ != sftpStatus {
		t.Fatalf("expected STATUS error for existing CREAT|EXCL file, got %d", typ)
	}
	rr = &sftpReader{b: body}
	_, _ = rr.u32()
	if code, _ := rr.u32(); code == statusOK {
		t.Fatalf("expected non-OK status for CREAT|EXCL on existing file")
	}

	// 3. OPEN with APPEND and write at offset 0 must append to end of file
	typ, body = openReq(5, "exclusive.txt", sftpFlagWrite|sftpFlagAppend)
	if typ != sftpHandle {
		t.Fatalf("expected HANDLE for APPEND open, got %d", typ)
	}
	rr = &sftpReader{b: body}
	_, _ = rr.u32()
	appendHID, _ := rr.str()

	wp = appendU32(nil, 6)
	wp = appendStr(wp, appendHID)
	wp = appendU64(wp, 0) // offset ignored in APPEND mode
	wp = appendStr(wp, "world")
	if err := writeSFTPPacket(cli, sftpWrite, wp); err != nil {
		t.Fatal(err)
	}
	typ, body = readSFTPPacket(t, cli)
	if typ != sftpStatus {
		t.Fatalf("expected STATUS for append write, got %d", typ)
	}
	rr = &sftpReader{b: body}
	_, _ = rr.u32()
	if code, _ := rr.u32(); code != statusOK {
		t.Fatalf("append write failed with status %d", code)
	}

	cp = appendU32(nil, 7)
	cp = appendStr(cp, appendHID)
	_ = writeSFTPPacket(cli, sftpClose, cp)
	_, _ = readSFTPPacket(t, cli)

	got, err := os.ReadFile(filepath.Join(root, "exclusive.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello world" {
		t.Fatalf("expected appended content %q, got %q", "hello world", string(got))
	}
}
