//go:build norain_setup && (windows || linux)

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"runtime"
)

//go:embed payload.bin
var payloadArchive []byte

func readPayload() (map[string][]byte, error) {
	// Pin the complete 1.0.0-rc1 platform archive before parsing any entries.
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("unsupported setup architecture: %s", runtime.GOARCH)
	}
	want := "375d55c8ca9b9f1899b5a3743ddac8c94db885bf2ce8956a9bf6afe79c7d8843"
	suffix := ""
	if runtime.GOOS == "windows" {
		want = "50a7bbf2939afd643435dca2b7e8e0731efac3440d58aa06cd8bb22a82b42c90"
		suffix = ".exe"
	}
	if fmt.Sprintf("%x", sha256.Sum256(payloadArchive)) != want {
		return nil, fmt.Errorf("embedded %s-amd64 archive failed SHA-256 verification", runtime.GOOS)
	}

	entries := make(map[string]string)
	for _, name := range []string{"norain", "norain-server", "norains"} {
		entries["dist/"+runtime.GOOS+"-amd64/"+name+suffix] = name + suffix
	}
	for _, name := range []string{"Go.txt", "go-toml.txt", "x-crypto.txt", "x-sys.txt"} {
		entries["licenses/"+name] = "licenses/" + name
	}
	files := make(map[string][]byte, len(entries))
	read := func(name string, regular bool, r io.Reader) error {
		key := entries[name]
		if !regular || files[key] != nil {
			return fmt.Errorf("invalid or duplicate payload entry: %s", name)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if len(data) == 0 {
			return fmt.Errorf("empty payload entry: %s", name)
		}
		files[key] = data
		return nil
	}

	src := bytes.NewReader(payloadArchive)
	if runtime.GOOS == "windows" {
		z, err := zip.NewReader(src, src.Size())
		if err != nil {
			return nil, err
		}
		for _, f := range z.File {
			if entries[f.Name] == "" {
				continue
			}
			r, err := f.Open()
			if err != nil {
				return nil, err
			}
			err = read(f.Name, f.Mode().IsRegular(), r)
			closeErr := r.Close()
			if err != nil {
				return nil, err
			}
			if closeErr != nil {
				return nil, closeErr
			}
		}
	} else {
		gz, err := gzip.NewReader(src)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if entries[h.Name] != "" {
				if err := read(h.Name, h.Typeflag == tar.TypeReg, tr); err != nil {
					return nil, err
				}
			}
		}
		if _, err := io.Copy(io.Discard, gz); err != nil {
			return nil, err
		}
	}
	for name, key := range entries {
		if files[key] == nil {
			return nil, fmt.Errorf("missing payload entry: %s", name)
		}
	}
	return files, nil
}
