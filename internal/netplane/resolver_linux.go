package netplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// ResolverFile is limited to an exclusively managed directory with a static
// resolv.conf. Symlinks and managed resolver stubs are deliberately unsupported.
type ResolverFile struct {
	root           *os.Root
	prior, current []byte
	perm           os.FileMode
}

func readStatic(root *os.Root) ([]byte, os.FileMode, error) {
	info, err := root.Lstat("resolv.conf")
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil, 0, errors.New("expected small regular resolver file")
	}
	b, err := root.ReadFile("resolv.conf")
	return b, info.Mode().Perm(), err
}

func (r *ResolverFile) replace(data []byte) error {
	stage := fmt.Sprintf(".norain-resolver-%d.tmp", os.Getpid())
	f, err := r.root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer r.root.Remove(stage)
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(r.perm)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return r.root.Rename(stage, "resolv.conf")
}

// planResolver reads a snapshot before any change is made.
func planResolver(root *os.Root, servers []netip.Addr) (*ResolverFile, error) {
	if root == nil || len(servers) == 0 || len(servers) > 3 {
		return nil, errors.New("invalid resolver configuration")
	}
	var b strings.Builder
	for _, a := range servers {
		if !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" {
			return nil, errors.New("invalid resolver address")
		}
		fmt.Fprintf(&b, "nameserver %s\n", a)
	}
	old, perm, err := readStatic(root)
	if err != nil {
		return nil, err
	}
	r := &ResolverFile{root: root, prior: old, current: []byte(b.String()), perm: perm}

	return r, nil
}

const dnsJournal = ".norain-tun-dns.json"

// ErrResolverConflict leaves the record intact for a later owner-checked retry.
var ErrResolverConflict = errors.New("resolver changed after apply; original snapshot retained")

type dnsRecord struct {
	Owner          string
	Prior, Current []byte
	Perm           os.FileMode
}

// ResolverLease holds a cooperative lock on an exclusively managed static
// resolver directory. The recovery record is synced before the actual switch.
type ResolverLease struct {
	dir   *os.File
	root  *os.Root
	owner string
}

func lockResolver(root *os.Root, owner string) (*ResolverLease, error) {
	if owner == "" || root == nil {
		return nil, errors.New("missing resolver owner")
	}
	d, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	if e = unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		d.Close()
		return nil, e
	}
	return &ResolverLease{d, root, owner}, nil
}
func ApplyResolver(root *os.Root, owner string, servers []netip.Addr) (*ResolverLease, error) {
	lease, e := lockResolver(root, owner)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			lease.dir.Close()
		}
	}()
	r, e := planResolver(root, servers)
	if e != nil {
		return nil, e
	}
	f, e := root.OpenFile(dnsJournal, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, e
	}
	e = json.NewEncoder(f).Encode(dnsRecord{owner, r.prior, r.current, r.perm})
	if e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e == nil {
		e = lease.dir.Sync()
	}
	if e != nil {
		root.Remove(dnsJournal)
		return nil, e
	}
	original, perm, e := readStatic(root)
	if e != nil || perm != r.perm || !bytes.Equal(original, r.prior) {
		root.Remove(dnsJournal)
		return nil, errors.New("resolver changed before apply")
	}
	if e = r.replace(r.current); e != nil {
		root.Remove(dnsJournal)
		return nil, e
	}
	ok = true
	return lease, nil
}

// RestoreResolver only restores the named owner's unchanged file. Live
// sessions retain their lock. Absent records make a repeated restore safe.
func RestoreResolver(root *os.Root, owner string) error {
	lease, e := lockResolver(root, owner)
	if e != nil {
		return e
	}
	return lease.Restore()
}
func (l *ResolverLease) Restore() error {
	defer l.dir.Close()
	st, e := l.root.Lstat(dnsJournal)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 128*1024 {
		return errors.New("unsafe resolver journal")
	}
	b, e := l.root.ReadFile(dnsJournal)
	if e != nil {
		return e
	}
	var rec dnsRecord
	if json.Unmarshal(b, &rec) != nil || rec.Owner != l.owner || len(rec.Current) == 0 || rec.Perm != rec.Perm.Perm() {
		return errors.New("IDENTITY_MISMATCH")
	}
	current, perm, e := readStatic(l.root)
	if e != nil {
		return e
	}
	if perm != rec.Perm || (!bytes.Equal(current, rec.Current) && !bytes.Equal(current, rec.Prior)) {
		return ErrResolverConflict
	}
	if !bytes.Equal(current, rec.Prior) {
		r := ResolverFile{root: l.root, perm: rec.Perm}
		if e = r.replace(rec.Prior); e != nil {
			return e
		}
	}
	if e = l.dir.Sync(); e != nil {
		return e
	}
	if e = l.root.Remove(dnsJournal); e != nil {
		return e
	}
	return l.dir.Sync()
}
