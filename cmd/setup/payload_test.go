//go:build norain_setup && (windows || linux)

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"
)

type payloadTestEntry struct {
	name, data string
	link       bool
}

func makePayloadArchive(t *testing.T, platform string, entries []payloadTestEntry) []byte {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if platform == "windows" {
		z := zip.NewWriter(&buf)
		for _, e := range entries {
			h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
			if e.link {
				h.SetMode(fs.ModeSymlink | 0777)
			}
			w, err := z.CreateHeader(h)
			check(err)
			_, err = w.Write([]byte(e.data))
			check(err)
		}
		check(z.Close())
	} else {
		gz := gzip.NewWriter(&buf)
		tr := tar.NewWriter(gz)
		for _, e := range entries {
			if e.link {
				check(tr.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeSymlink, Linkname: e.data}))
				continue
			}
			check(tr.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Size: int64(len(e.data))}))
			_, err := tr.Write([]byte(e.data))
			check(err)
		}
		check(tr.Close())
		check(gz.Close())
	}
	return buf.Bytes()
}

func TestPayloadArchive(t *testing.T) {
	for _, platform := range []string{"windows", "linux"} {
		t.Run(platform, func(t *testing.T) {
			suffix := ""
			if platform == "windows" {
				suffix = ".exe"
			}
			prefix := "dist/" + platform + "-amd64/"
			entries := []payloadTestEntry{
				{name: prefix + "norain" + suffix, data: "client"},
				{name: prefix + "norain-server" + suffix, data: "server"},
				{name: prefix + "norains" + suffix, data: "cli"},
				{name: "licenses/Go.txt", data: "go"},
				{name: "licenses/go-toml.txt", data: "toml"},
				{name: "licenses/x-crypto.txt", data: "crypto"},
				{name: "licenses/x-sys.txt", data: "sys"},
				{name: "licenses/quic-go.txt", data: "quic"},
				{name: "licenses/x-net.txt", data: "net"},
				{name: "licenses/vendor-notices.txt", data: "third-party notices"},
			}
			if platform == "windows" {
				entries = append(entries, payloadTestEntry{name: prefix + "norain-desktop.exe", data: "desktop"})
			}
			want := make(map[string][]byte)
			for _, e := range entries {
				want[strings.TrimPrefix(e.name, prefix)] = []byte(e.data)
			}
			entries = append(entries, payloadTestEntry{name: "README.md", data: "ignore"})
			for _, tc := range []struct {
				name    string
				edit    func([]payloadTestEntry) []payloadTestEntry
				errText string
			}{
				{"valid", nil, ""},
				{"missing binary", func(es []payloadTestEntry) []payloadTestEntry {
					return es[1:]
				}, "missing payload entry: " + entries[0].name},
				{"missing license", func(es []payloadTestEntry) []payloadTestEntry {
					return append(es[:6], es[7:]...)
				}, "missing payload entry: licenses/x-sys.txt"},
				{"duplicate", func(es []payloadTestEntry) []payloadTestEntry {
					return append(es, es[1])
				}, "invalid or duplicate payload entry: " + entries[1].name},
				{"symlink", func(es []payloadTestEntry) []payloadTestEntry {
					es[2].link = true
					return es
				}, "invalid or duplicate payload entry: " + entries[2].name},
				{"empty", func(es []payloadTestEntry) []payloadTestEntry {
					es[3].data = ""
					return es
				}, "empty payload entry: licenses/Go.txt"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					es := entries
					if tc.edit != nil {
						es = tc.edit(append([]payloadTestEntry(nil), entries...))
					}
					data := makePayloadArchive(t, platform, es)
					got, err := readPayloadArchive(platform, data, fmt.Sprintf("%x", sha256.Sum256(data)))
					if tc.errText != "" {
						if err == nil || !strings.Contains(err.Error(), tc.errText) || got != nil {
							t.Fatalf("got %v, %v; want no files and %q", got, err, tc.errText)
						}
						return
					}
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("got %v, %v; want %v", got, err, want)
					}
				})
			}
			t.Run("digest before parsing", func(t *testing.T) {
				data := makePayloadArchive(t, platform, entries)
				digest := fmt.Sprintf("%x", sha256.Sum256(data))
				got, err := readPayloadArchive(platform, data[:1], digest)
				if got != nil || err == nil || !strings.Contains(err.Error(), "SHA-256 verification") {
					t.Fatalf("got %v, %v; want digest failure", got, err)
				}
			})
		})
	}
}
