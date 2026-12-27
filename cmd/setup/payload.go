//go:build norain_setup && (windows || linux)

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"runtime"
	"strings"
)

// Set by cmd/package from the exact platform archive and its license inventory.
var payloadSHA256 string
var licenseList = "Go.txt,go-toml.txt,x-crypto.txt,x-sys.txt,quic-go.txt,x-net.txt,vendor-notices.txt"

func readPayload() (map[string][]byte, error) {
	// Missing or changed pins must fail before parsing any entries.
	if runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("unsupported setup architecture: %s", runtime.GOARCH)
	}
	return readPayloadArchive(runtime.GOOS, payloadArchive, payloadSHA256)
}

func readPayloadArchive(platform string, archive []byte, want string) (map[string][]byte, error) {
	suffix := ""
	switch platform {
	case "windows":
		suffix = ".exe"
	case "linux":
	default:
		return nil, fmt.Errorf("unsupported setup platform: %s", platform)
	}
	if fmt.Sprintf("%x", sha256.Sum256(archive)) != want {
		return nil, fmt.Errorf("embedded %s-amd64 archive failed SHA-256 verification", platform)
	}

	entries := make(map[string]string)
	if platform == "windows" {
		entries["dist/windows-amd64/norain-desktop.exe"] = "norain-desktop.exe"
	}
	for _, name := range []string{"norain", "norain-server", "norains"} {
		entries["dist/"+platform+"-amd64/"+name+suffix] = name + suffix
	}
	for _, name := range strings.Split(licenseList, ",") {
		if strings.ContainsAny(name, "/\\") || !strings.HasSuffix(name, ".txt") || entries["licenses/"+name] != "" {
			return nil, fmt.Errorf("invalid license inventory: %q", name)
		}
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

	src := bytes.NewReader(archive)
	if platform == "windows" {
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
