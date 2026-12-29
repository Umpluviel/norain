//go:build linux && meshguest

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// The real proxy forbids local and reserved addresses. In this NIC-less guest
// a single local-delivery route terminates the two built-in probe URLs on the
// fixture without assigning the address to a network interface.
func localRoute(index int) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	must(err)
	defer unix.Close(fd)
	msg := []byte{unix.AF_INET, 32, 0, 0, unix.RT_TABLE_LOCAL, unix.RTPROT_STATIC, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, 0, 0, 0, 0}
	msg = append(msg, 8, 0, unix.RTA_DST, 0, 11, 22, 33, 44, 8, 0, unix.RTA_OIF, 0)
	msg = binary.LittleEndian.AppendUint32(msg, uint32(index))
	header := unix.NlMsghdr{Len: uint32(unix.NLMSG_HDRLEN + len(msg)), Type: unix.RTM_NEWROUTE, Flags: unix.NLM_F_REQUEST | unix.NLM_F_ACK | unix.NLM_F_CREATE | unix.NLM_F_EXCL, Seq: 1}
	var request bytes.Buffer
	must(binary.Write(&request, binary.LittleEndian, header))
	request.Write(msg)
	must(unix.Sendto(fd, request.Bytes(), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}))
	ack := make([]byte, 2048)
	n, _, err := unix.Recvfrom(fd, ack, 0)
	must(err)
	require(n >= 20 && binary.LittleEndian.Uint16(ack[4:6]) == unix.NLMSG_ERROR && binary.LittleEndian.Uint32(ack[16:20]) == 0, "guest fixture route rejected")
}

var ownerPID atomic.Int64
var verified atomic.Int64
var unexpected atomic.Bool

// Verify that the accepted socket's counterpart belongs to the provider core,
// rather than merely trusting the client-side reachability score.
func providerSocket(remote string) bool {
	_, port, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	localSuffix := fmt.Sprintf(":%04X", number)
	table, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(table), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || !strings.HasSuffix(f[1], localSuffix) || f[2] != "2C21160B:01BB" || f[3] != "01" {
			continue
		}
		dir := fmt.Sprintf("/proc/%d/fd/", ownerPID.Load())
		entries, err := os.ReadDir(dir)
		if err != nil {
			return false
		}
		for _, entry := range entries {
			target, err := os.Readlink(dir + entry.Name())
			if err == nil && target == "socket:["+f[9]+"]" {
				return true
			}
		}
	}
	return false
}

func startFixture(index int) {
	localRoute(index)
	hosts := []string{"speed.cloudflare.com", "www.apple.com"}
	write("/etc/hosts", []byte("127.0.0.1 localhost\n11.22.33.44 "+strings.Join(hosts, " ")+"\n"))
	// The one-use trust anchor and private key exist only in this RAM appliance.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	cert := &x509.Certificate{DNSNames: hosts, SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	must(err)
	write("/tmp/fixture.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	must(os.Setenv("SSL_CERT_FILE", "/tmp/fixture.crt"))
	ln, err := net.Listen("tcp4", "11.22.33.44:443")
	must(err)
	server := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}, MinVersion: tls.VersionTLS13})
	body := make([]byte, 8192)
	go func() {
		err := http.Serve(server, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !providerSocket(r.RemoteAddr) {
				unexpected.Store(true)
				http.Error(w, "wrong process", http.StatusForbidden)
				return
			}
			verified.Add(1)
			_, _ = w.Write(body)
		}))
		fmt.Println("fixture stopped", err)
	}()
}

func measure(a, b *node) {
	ownerPID.Store(int64(a.cmd.Process.Pid))
	verified.Store(0)
	s := b.api("measure", nil).State
	require(!unexpected.Load(), "probe bypassed provider PID")
	require(s != nil && len(s.Exits) == 1 && s.Exits[0].Reachable > 0 && verified.Load() > 0, "no authenticated HTTPS probe completed")
	fmt.Printf("authorized HTTPS provider_pid=%d requests=%d reachable=%d\n", ownerPID.Load(), verified.Load(), s.Exits[0].Reachable)
}
