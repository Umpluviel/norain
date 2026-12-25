//go:build !norain_guest

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"norain.local/norain/internal/nrp"
)

const windowsClient = "dist/windows-amd64/norain.exe"
const linuxClient = "dist/linux-amd64/norain"

// Issue two short-lived leaves for the two test-generated public keys. The
// issuer never goes to disk. Neither platform receives the other's private key.
func issueCrossPair(home, guestPEM string) (*nrp.Node, nrp.Object, error) {
	hostPEM, err := os.ReadFile(filepath.Join(home, "device.crt"))
	if err != nil {
		return nil, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	network := nrp.ID()
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Norain Lab " + network},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(15 * time.Minute),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	encode := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	issue := func(name string, serial int64, original []byte) (nrp.Object, error) {
		block, _ := pem.Decode(original)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("missing test certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if cert.Subject.CommonName != name || cert.IsCA {
			return nil, errors.New("wrong test identity")
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{CommonName: name, OrganizationalUnit: []string{"client"}}, DNSNames: []string{name},
			NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, root, cert.PublicKey, key)
		if err != nil {
			return nil, err
		}
		return nrp.Object{"network": network, "ca.crt": encode(der), "device.crt": encode(raw)}, nil
	}
	a, err := issue("C1", 2, hostPEM)
	if err != nil {
		return nil, nil, err
	}
	b, err := issue("C2", 3, []byte(guestPEM))
	if err != nil {
		return nil, nil, err
	}
	n, err := bindIdentity(home, "C1", a)
	return n, b, err
}

func hostExchange(ctx context.Context, dir string, plan manifest, link net.Conn, report nrp.Object) (err error) {
	if err := link.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		return err
	}
	hello, err := nrp.Receive(link)
	if err != nil {
		return fmt.Errorf("guest hello: %w", err)
	}
	if hello["cross_id"] != plan.CrossID {
		return errors.New("wrong guest instance")
	}
	lab := filepath.Join(dir, "lab")
	if _, err := nrp.Init(lab); err != nil {
		return err
	}
	leaf, _ := hello["device.crt"].(string)
	c1, cert, err := issueCrossPair(filepath.Join(lab, "C1"), leaf)
	if err != nil {
		return err
	}
	if err := nrp.Send(link, cert); err != nil {
		return err
	}
	return exchangeFiles(ctx, c1, "C2", windowsClient, link, report)
}

func verifyCross(work, tools, evidence string) (err error) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		return errors.New("-cross requires Windows amd64")
	}
	if err := os.MkdirAll(work, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(work, "cross-")
	if err != nil {
		return err
	}
	defer func(path string) { err = errors.Join(err, os.RemoveAll(path)) }(dir)
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	kernel := filepath.Join(tools, "boot", "vmlinuz-virt")
	if h, err := fileHash(kernel); err != nil {
		return err
	} else if h != kernelHash {
		return errors.New("unexpected test kernel SHA-256")
	}
	sums, err := os.ReadFile("dist/SHA256SUMS")
	if err != nil {
		return err
	}
	checksums := strings.ReplaceAll(string(sums), "\r\n", "\n")
	hashes := map[string]string{}
	for _, file := range []string{windowsClient, linuxClient} {
		h, err := fileHash(file)
		if err != nil {
			return err
		}
		if !strings.Contains("\n"+checksums+"\n", "\n"+h+"  "+file+"\n") {
			return fmt.Errorf("binary checksum mismatch: %s", file)
		}
		hashes[file] = h
	}
	if _, err := linuxGo("build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-tags=norain_guest,norain_cross", "-o", filepath.Join(dir, "init"), "./scripts/linuxvm"); err != nil {
		return err
	}
	payload, err := os.ReadFile(linuxClient)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(payload)) != hashes[linuxClient] {
		return errors.New("Linux release changed during preparation")
	}
	plan := manifest{CrossID: nrp.ID(), Binaries: []binary{{"norain", "C", hashes[linuxClient]}}}
	image := filepath.Join(dir, "cross.cpio.gz")
	f, err := os.Create(image)
	if err != nil {
		return err
	}
	if err := errors.Join(writeImage(f, dir, plan, map[string][]byte{linuxClient: payload}), f.Close()); err != nil {
		return err
	}
	if err := os.MkdirAll(evidence, 0755); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	qemu := filepath.Join(tools, "qemu", "qemu-system-x86_64.exe")
	args := append(guestArgs(tools, kernel, image, false), "-device", "virtio-serial-pci,id=cross",
		"-chardev", fmt.Sprintf("socket,id=wire,host=127.0.0.1,port=%d,server=off,nodelay=on", listener.Addr().(*net.TCPAddr).Port),
		"-device", "virtserialport,bus=cross.0,nr=1,chardev=wire,name=norain.test")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var log bytes.Buffer
	cmd := exec.CommandContext(ctx, qemu, args...)
	cmd.Stdout, cmd.Stderr = &log, &log
	started := time.Now()
	if err := cmd.Start(); err != nil {
		return err
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait(); listener.Close() }()
	report := nrp.Object{"status": "passed", "transport": "virtio-serial", "nic": "none", "initiators": []string{"Windows C1", "Linux C2"},
		"binary_sha256": hashes, "kernel_sha256": kernelHash}
	_ = listener.SetDeadline(time.Now().Add(30 * time.Second))
	link, err := listener.AcceptTCP()
	if err == nil {
		listener.Close()
		err = hostExchange(ctx, dir, plan, link, report)
		link.Close()
	}
	if err != nil {
		// Let PID 1 flush a diagnostic and power down before terminating QEMU.
		time.AfterFunc(2*time.Second, cancel)
	}
	err = errors.Join(err, <-wait)
	report["elapsed_ms"] = time.Since(started).Milliseconds()
	if strings.Count(log.String(), "NORAIN_VM_CROSS_PASS") != 1 || strings.Contains(log.String(), "NORAIN_VM_FAIL") {
		err = errors.Join(err, errors.New("Linux guest did not confirm clean completion"))
	}
	if err != nil {
		report["status"] = "failed"
		report["error"] = err.Error()
	}
	raw, marshalErr := json.MarshalIndent(report, "", "  ")
	if marshalErr != nil {
		return errors.Join(err, marshalErr)
	}
	fmt.Println(string(raw))
	return errors.Join(err, os.WriteFile(filepath.Join(evidence, "cross.txt"), log.Bytes(), 0600),
		os.WriteFile(filepath.Join(evidence, "cross.json"), raw, 0600))
}
