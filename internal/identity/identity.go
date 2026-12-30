// Package identity owns device keys, enrollment and signed network snapshots.
package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"syscall"
	"time"
)

var Subnet = netip.MustParsePrefix("10.66.0.0/24")
var namePattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,32}$")

type Device struct {
	Name, Address string
	Cert, WireKey []byte
}

type Keys struct {
	Device            Device
	Seed, WirePrivate []byte
}

func (k Keys) Signer() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(k.Seed) }

func (d Device) ID() string { h := sha256.Sum256(d.Cert); return hex.EncodeToString(h[:]) }

func (d Device) Public() ed25519.PublicKey {
	c, e := x509.ParseCertificate(d.Cert)
	if e != nil {
		return nil
	}
	p, _ := c.PublicKey.(ed25519.PublicKey)
	return p
}

func ValidAddress(s string) bool {
	a, e := netip.ParseAddrPort(s)
	ip := a.Addr()
	return e == nil && a.Port() != 0 && !ip.Is4In6() && ip.Zone() == "" && (ip.IsGlobalUnicast() || ip.IsLoopback()) && !Subnet.Contains(ip)
}

func (d Device) Validate() error {
	if !namePattern.MatchString(d.Name) {
		return errors.New("name must contain 1-32 letters, digits, _ or -")
	}
	if d.Address != "" && !ValidAddress(d.Address) {
		return fmt.Errorf("invalid physical IP:port %q", d.Address)
	}
	c, e := x509.ParseCertificate(d.Cert)
	if e != nil || len(d.Public()) != 32 || c.IsCA || c.VerifyHostname("norain.invalid") != nil || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return errors.New("invalid device certificate")
	}
	if len(d.WireKey) != 32 || bytes.Equal(d.WireKey, make([]byte, 32)) {
		return errors.New("invalid WireGuard public key")
	}
	return nil
}

// CheckCurrent is for new enrollment and startup only. Checking the wall
// clock during historical replay would invalidate other members' rosters.
func (d Device) CheckCurrent() error {
	_, err := d.remainingValidity()
	return err
}

func (d Device) remainingValidity() (time.Duration, error) {
	c, err := x509.ParseCertificate(d.Cert)
	if err != nil {
		return 0, errors.New("设备证书无效，请核对原设备身份")
	}
	now := time.Now()
	if now.Before(c.NotBefore) {
		return 0, errors.New("设备证书尚未生效，请核对系统时间")
	}
	if !now.Before(c.NotAfter) {
		return 0, fmt.Errorf("设备证书已于 %s 过期，请核对系统时间。请保留原密钥，在独立配置中申请新身份并重新邀请", c.NotAfter.UTC().Format(time.RFC3339))
	}
	return c.NotAfter.Sub(now), nil
}

// Never rotate the key behind an existing trust anchor. Give the operator
// time to enroll a replacement and, when appropriate, transfer ownership.
func (d Device) ExpiryWarning() string {
	remaining, err := d.remainingValidity()
	if err != nil {
		return err.Error()
	}
	const day = 24 * time.Hour
	if remaining > 30*day {
		return ""
	}
	return fmt.Sprintf("设备证书将在 %d 天内过期，请提前申请新身份并交接权限。", (remaining+day-1)/day)
}

func Generate(name, addr string) (Keys, error) {
	// Do not persist a host-only alias as an advertised listener. Keep
	// legacy signed rosters readable even if such a listener is unusable.
	if ap, err := netip.ParseAddrPort(addr); err == nil && SharedSubnet.Contains(ap.Addr().Unmap()) {
		return Keys{}, errors.New("请使用物理网卡的监听地址，不能使用共享网卡地址")
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return Keys{}, e
	}
	w, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return Keys{}, e
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), DNSNames: []string{"norain.invalid"}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(180 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, t, t, pub, key)
	if e != nil {
		return Keys{}, e
	}
	k := Keys{Device{name, addr, der, w.PublicKey().Bytes()}, key.Seed(), w.Bytes()}
	return k, k.Device.Validate()
}

func (k Keys) Validate() error {
	w, e := ecdh.X25519().NewPrivateKey(k.WirePrivate)
	if e != nil || len(k.Seed) != 32 || !bytes.Equal(k.Signer().Public().(ed25519.PublicKey), k.Device.Public()) || !bytes.Equal(w.PublicKey().Bytes(), k.Device.WireKey) {
		return errors.New("device keys do not match")
	}
	return k.Device.Validate()
}

type Request struct {
	Device    Device
	Signature []byte
}

func encoded(v any) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}

func (k Keys) Request() Request {
	return Request{k.Device, ed25519.Sign(k.Signer(), encoded(k.Device))}
}

func (r Request) Validate() error {
	if e := r.Device.Validate(); e != nil {
		return e
	}
	if !ed25519.Verify(r.Device.Public(), encoded(r.Device), r.Signature) {
		return errors.New("invalid enrollment request")
	}
	return nil
}

type Member struct {
	Device
	IP netip.Addr
	// The signed enrollment version changes even when a removed device
	// rejoins using its old keys, address and name.
	Joined uint64 `json:",omitempty"`
}

type Roster struct {
	Version   uint64
	Members   []Member
	Signature []byte
	Authority *Authority `json:",omitempty"`
}

func (r Roster) Owner() string {
	// Shared networks pin the founding certificate for verification only.
	// The founding member has no special authority and can be removed.
	if r.Shared() {
		if len(r.Authority.Base.Members) == 0 {
			return ""
		}
		return r.Authority.Base.Members[0].ID()
	}
	if len(r.Members) == 0 {
		if r.Dissolved() {
			return r.Authority.Changes[len(r.Authority.Changes)-1].Actor
		}
		return ""
	}
	return r.Members[0].ID()
}

func (r Roster) Find(id string) (Member, bool) {
	for _, m := range r.Members {
		if m.ID() == id {
			return m, true
		}
	}
	return Member{}, false
}

func (r Roster) ByIP(ip netip.Addr) (Member, bool) {
	for _, m := range r.Members {
		if m.IP == ip {
			return m, true
		}
	}
	return Member{}, false
}

func (r Roster) body() []byte { r.Signature = nil; return encoded(r) }

func (r Roster) Verify(owner string) error {
	if r.Authority != nil {
		if owner == "" || owner != r.Owner() {
			return errors.New("unexpected network owner")
		}
		_, err := r.replay()
		return err
	}
	if r.Version == 0 || len(r.Members) < 1 || len(r.Members) > 254 || r.Owner() != owner || r.Members[0].IP != Subnet.Addr().Next() {
		return errors.New("untrusted network or invalid version")
	}
	seen := map[string]bool{}
	for _, m := range r.Members {
		if e := m.Validate(); e != nil {
			return e
		}
		if m.Joined > r.Version || !Subnet.Contains(m.IP) || m.IP == Subnet.Addr() || !Subnet.Contains(m.IP.Next()) {
			return errors.New("invalid virtual address")
		}
		for _, v := range []string{"name/" + m.Name, "ip/" + m.IP.String(), "key/" + string(m.Public()), "wg/" + string(m.WireKey)} {
			if seen[v] {
				return fmt.Errorf("duplicate member field for %s", m.Name)
			}
			seen[v] = true
		}
	}
	if !ed25519.Verify(r.Members[0].Public(), r.body(), r.Signature) {
		return errors.New("invalid network signature")
	}
	return nil
}

func (r Roster) sign(k Keys) (Roster, error) {
	r.Version++
	r.Signature = ed25519.Sign(k.Signer(), r.body())
	return r, r.Verify(k.Device.ID())
}

func Create(k Keys) (Roster, error) {
	if err := k.Device.CheckCurrent(); err != nil {
		return Roster{}, err
	}
	return (Roster{Members: []Member{{Device: k.Device, IP: Subnet.Addr().Next(), Joined: 1}}}).sign(k)
}

func (r Roster) Invite(k Keys, q Request) (Roster, error) {
	if err := k.Device.CheckCurrent(); err != nil {
		return Roster{}, fmt.Errorf("签发方: %w", err)
	}
	if err := q.Device.CheckCurrent(); err != nil {
		return Roster{}, fmt.Errorf("申请方: %w", err)
	}
	if ep, err := netip.ParseAddrPort(q.Device.Address); err == nil && SharedSubnet.Contains(ep.Addr().Unmap()) {
		return Roster{}, errors.New("申请使用了共享网卡虚拟地址，请用物理地址重新申请")
	}
	if r.Authority != nil {
		return r.issue(k, change{AuditEntry: AuditEntry{Action: "invite", Target: q.Device.ID()}, Invitation: &q})
	}
	if e := r.Verify(k.Device.ID()); e != nil {
		return Roster{}, e
	}
	if e := q.Validate(); e != nil {
		return Roster{}, e
	}
	ip := Subnet.Addr().Next()
	for {
		if _, ok := r.ByIP(ip); !ok {
			break
		}
		ip = ip.Next()
	}
	r.Members = append(append([]Member{}, r.Members...), Member{Device: q.Device, IP: ip, Joined: r.Version + 1})
	return r.sign(k)
}

func (r Roster) Remove(k Keys, name string) (Roster, error) {
	if r.Authority != nil {
		for _, m := range r.Members {
			if m.Name == name {
				return r.issue(k, change{AuditEntry: AuditEntry{Action: "remove", Target: m.ID()}})
			}
		}
		return Roster{}, errors.New("no removable member with that name")
	}
	if e := r.Verify(k.Device.ID()); e != nil {
		return Roster{}, e
	}
	for i, m := range r.Members {
		if i > 0 && m.Name == name {
			r.Members = append(append([]Member{}, r.Members[:i]...), r.Members[i+1:]...)
			return r.sign(k)
		}
	}
	return Roster{}, errors.New("no removable member with that name")
}

func Read[T any](path string) (v T, err error) {
	b, err := ReadFile(path)
	if err != nil {
		return v, err
	}
	err = json.Unmarshal(b, &v)
	return
}

func Write(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".norain-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	// A Windows reader can briefly deny FILE_SHARE_DELETE. Keep the atomic
	// replacement and surface a persistent failure to all durable writers.
	for attempt := 0; ; attempt++ {
		e = os.Rename(f.Name(), path)
		if runtime.GOOS != "windows" || e == nil || attempt >= 5 ||
			!(errors.Is(e, os.ErrPermission) || errors.Is(e, syscall.Errno(32))) {
			return e
		}
		time.Sleep((5 * time.Millisecond) << attempt)
	}
}
