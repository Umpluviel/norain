package nrp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/statefile"
)

const enrollProtocol = "norain-enroll/1"

// The invitation is a temporary bearer credential. Never include it in status,
// the command line, or the service's normal control protocol.
type invitation struct {
	Replaces                             string `json:",omitempty"`
	Server                               Address
	Port                                 int
	Network, Device, Secret, Fingerprint string
	Expires                              time.Time
	CA                                   []byte
}

func newHome(home string, init func(string) error) error {
	if err := os.MkdirAll(filepath.Dir(home), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(home, 0700); err != nil {
		if os.IsExist(err) {
			return errors.New("ALREADY_EXISTS")
		}
		return err
	}
	// Never delete a caller-supplied tree on failure. Stage inside our new
	// directory, publishing the manifest only after verifying the entire identity.
	stage, err := os.MkdirTemp(home, ".enroll-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = init(stage); err != nil {
		os.RemoveAll(stage)
		os.Remove(home)
		return err
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == "identity.json" {
			continue
		}
		if err = os.Rename(filepath.Join(stage, entry.Name()), filepath.Join(home, entry.Name())); err != nil {
			return err
		}
	}
	return os.Rename(filepath.Join(stage, "identity.json"), filepath.Join(home, "identity.json"))
}

func CreateNetwork(home, device string) (Object, error) {
	if home == "" || !ValidDeviceID(device) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	var result Object
	err := newHome(home, func(home string) error {
		ca := filepath.Join(home, "authority")
		if _, e := InitCA(ca); e != nil {
			return e
		}
		if e := writeFileAtomic(filepath.Join(home, "owner.token"), []byte(ID()), 0600); e != nil {
			return e
		}
		var e error
		result, e = IssueDeviceWithRole(ca, home, device, "server", nil, 365)
		return e
	})
	return result, err
}

func checkMember(st CAState, n *Node, id string) error {
	if !n.IsServer() || st.Network != n.Network || st.Devices[n.Device].Fingerprint != n.Fingerprint {
		return errors.New("IDENTITY_MISMATCH")
	}
	for name := range st.Devices {
		if strings.EqualFold(name, id) {
			return errors.New("ALREADY_EXISTS")
		}
	}
	return nil
}

func Invite(ctx context.Context, n *Node, device, listen, locator string, ttl time.Duration, ready func([]byte) error) (Object, error) {
	return inviteMember(ctx, n, device, "", listen, locator, ttl, ready)
}

func Reinvite(ctx context.Context, n *Node, retired, listen, locator string, ttl time.Duration, ready func([]byte) error) (Object, error) {
	id, err := n.NextMemberID(retired)
	if err != nil {
		return nil, err
	}
	return inviteMember(ctx, n, id, retired, listen, locator, ttl, ready)
}

func inviteMember(ctx context.Context, n *Node, device, retired, listen, locator string, ttl time.Duration, ready func([]byte) error) (Object, error) {
	addr, err := ParseAddress(locator)
	if err != nil || n == nil || addr.Device != n.Device || !isValidPeerHost(addr.Host) || !ValidDeviceID(device) || ttl <= 0 || ttl > time.Hour || ready == nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	caDir := filepath.Join(n.Home, "authority")
	st, _, _, ca, err := loadCA(caDir)
	if err != nil {
		return nil, err
	}
	if err = checkMember(st, n, device); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, errors.New("LOCAL_CONFLICT")
	}
	defer ln.Close()
	inv := invitation{Replaces: retired, Server: addr, Port: ln.Addr().(*net.TCPAddr).Port, Device: device, Network: n.Network, Secret: ID(), Fingerprint: n.Fingerprint, Expires: time.Now().Add(ttl).UTC(), CA: ca}
	ctx, cancel := context.WithDeadline(ctx, inv.Expires)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	cfg := n.Config.Clone()
	cfg.ClientAuth = tls.NoClientCert
	cfg.VerifyConnection = nil // Enrollment authenticates the one-use invitation before issuance.
	cfg.NextProtos = []string{enrollProtocol}
	b, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	if err = ready(b); err != nil {
		return nil, err
	}
	for {
		raw, e := ln.Accept()
		if e != nil {
			if ctx.Err() == context.Canceled {
				return nil, errors.New("CANCELLED")
			}
			if ctx.Err() != nil {
				return nil, errors.New("INVITE_EXPIRED")
			}
			return nil, e
		}
		conn := tls.Server(raw, cfg)
		interrupt := context.AfterFunc(ctx, func() { raw.Close() })
		result, e := redeem(ctx, n, inv, conn)
		interrupt()
		conn.Close()
		if result != nil || e != nil {
			return result, e
		}
	}
}

// Only one redemption is processed at a time. A rejected handshake or wrong
// secret cannot consume the invitation. No CSR names or extensions are copied.
func redeem(ctx context.Context, n *Node, inv invitation, c *tls.Conn) (Object, error) {
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if c.HandshakeContext(ctx) != nil || c.ConnectionState().NegotiatedProtocol != enrollProtocol {
		return nil, nil
	}
	raw, err := Read(c, MaxControl)
	var req struct {
		Secret string
		CSR    []byte
	}
	if err != nil || json.Unmarshal(raw, &req) != nil || subtle.ConstantTimeCompare([]byte(req.Secret), []byte(inv.Secret)) != 1 {
		return nil, nil
	}
	csr, err := x509.ParseCertificateRequest(req.CSR)
	if err != nil || csr.CheckSignature() != nil {
		return nil, nil
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil
	}
	dir := filepath.Join(n.Home, "authority")
	lock, err := lockNode(filepath.Join(dir, "issue.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	st, ca, key, _, err := loadCA(dir)
	if err != nil {
		return nil, err
	}
	if err = checkMember(st, n, inv.Device); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if ctx.Err() != nil || !now.Before(inv.Expires) {
		return nil, errors.New("INVITE_EXPIRED")
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(st.NextSerial), Subject: pkix.Name{CommonName: inv.Device, OrganizationalUnit: []string{"client"}}, DNSNames: []string{inv.Device}, NotBefore: now.Add(-time.Minute), NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	leaf, err := x509.CreateCertificate(rand.Reader, cert, ca, pub, key)
	if err != nil {
		return nil, err
	}
	fp := fmt.Sprintf("%x", sha256.Sum256(leaf))
	member := IssuedDevice{Device: inv.Device, Role: "client", Serial: st.NextSerial, IssuedAt: now, Fingerprint: fp}
	if inv.Replaces != "" {
		id, e := nextMemberID(st, inv.Replaces)
		if e != nil || id != inv.Device {
			return nil, errors.New("STALE_GENERATION")
		}
		old := st.Devices[inv.Replaces]
		old.ReplacedBy = id
		member.Replaces = old.Device
		member.Note = old.Note
		member.DisplayName = memberName(old)
		st.Devices[old.Device] = old
	}
	st.Devices[inv.Device] = member
	st.NextSerial++
	if err = Save(filepath.Join(dir, "ca.json"), st); err != nil {
		return nil, err
	}
	if err = Write(c, leaf, MaxControl); err != nil {
		return nil, errors.New("RESULT_UNKNOWN")
	}
	return Object{"device": inv.Device, "network": n.Network, "fingerprint": fp, "state": "issued"}, nil
}

func readInvitation(path string) (invitation, error) {
	var inv invitation
	b, _, err := statefile.ReadSnapshot(path, MaxControl)
	if err != nil {
		return inv, err
	}
	if json.Unmarshal(b, &inv) != nil || !ValidDeviceID(inv.Device) || !ValidDeviceID(inv.Server.Device) || strings.EqualFold(inv.Server.Device, inv.Device) || !isValidPeerHost(inv.Server.Host) || inv.Port <= 0 || inv.Port > 65535 || inv.Server.Port <= 0 || inv.Server.Port > 65535 || len(inv.Network) != 32 || len(inv.Secret) != 32 || len(inv.Fingerprint) != 64 {
		return inv, errors.New("INVALID_INVITE")
	}
	if !time.Now().Before(inv.Expires) {
		return inv, errors.New("INVITE_EXPIRED")
	}
	return inv, nil
}

func JoinNetwork(ctx context.Context, home, path string, preview bool) (Object, error) {
	inv, err := readInvitation(path)
	if err != nil {
		return nil, err
	}
	if home == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(inv.CA) {
		return nil, errors.New("INVALID_INVITE")
	}
	locator := inv.Server.Device + "@" + net.JoinHostPort(inv.Server.Host, strconv.Itoa(inv.Server.Port))
	report := Object{"network": inv.Network, "device": inv.Device, "server": locator, "expires": inv.Expires, "network_io": !preview, "applied": false}
	if preview {
		return report, nil
	}
	err = newHome(home, func(home string) error {
		if err := os.Mkdir(filepath.Join(home, "files"), 0700); err != nil {
			return err
		}
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, priv)
		if err != nil {
			return err
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: inv.Server.Device, NextProtos: []string{enrollProtocol}}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		conn, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", net.JoinHostPort(inv.Server.Host, strconv.Itoa(inv.Port)))
		if err != nil {
			return errors.New("TARGET_UNAVAILABLE")
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		state := conn.(*tls.Conn).ConnectionState()
		if state.NegotiatedProtocol != enrollProtocol || fmt.Sprintf("%x", sha256.Sum256(state.PeerCertificates[0].Raw)) != inv.Fingerprint {
			return errors.New("IDENTITY_MISMATCH")
		}
		if Send(conn, Object{"Secret": inv.Secret, "CSR": csr}) != nil {
			return errors.New("CHANNEL_FAILED")
		}
		leaf, err := Read(conn, MaxControl)
		if err != nil {
			return errors.New("INVALID_INVITE")
		}
		fp, err := installLeaf(home, inv.Network, inv.Device, "client", priv, leaf, inv.CA)
		if err != nil {
			return err
		}
		if err = Save(filepath.Join(home, "peers.json"), []Address{inv.Server}); err != nil {
			return err
		}
		if err = Save(filepath.Join(home, "membership.json"), Object{"network": inv.Network, "server": inv.Server.Device}); err != nil {
			return err
		}
		if err = Save(filepath.Join(home, "identity.json"), Identity{Network: inv.Network, Device: inv.Device, Role: "client", Coordinator: inv.Server.Device}); err != nil {
			return err
		}
		report["fingerprint"], report["applied"] = fp, true
		return nil
	})
	return report, err
}

// Only an explicitly joined network requests auto-registration. Respect
// edits/removal of its static locator and the current service isolation state.
func (s *Service) restoreMembership() {
	if !s.node.IsClient() || s.isolated.Load() || s.healthOnly {
		return
	}
	var m struct{ Network, Server string }
	b, _, e := statefile.ReadSnapshot(filepath.Join(s.node.Home, "membership.json"), MaxControl)
	if e != nil || json.Unmarshal(b, &m) != nil || m.Network != s.node.Network {
		return
	}
	for _, a := range s.servers() {
		if a.Device == m.Server {
			return
		}
	}
	list, e := s.node.ReadStaticPeers()
	if e != nil {
		return
	}
	for _, a := range list {
		if a.Device != m.Server {
			continue
		}
		if _, e = s.register(a); e == nil {
			s.mu.Lock()
			if _, ok := s.locators[a.Device]; !ok {
				s.locators[a.Device] = a
			}
			s.mu.Unlock()
		}
		return
	}
}
