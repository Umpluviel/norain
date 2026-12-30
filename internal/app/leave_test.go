package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
)

// Each endpoint has its own independent member table, as in separate profiles.
type leaveProfile struct {
	mu   sync.Mutex
	keys identity.Keys
	r    identity.Roster
}

func (p *leaveProfile) RemoveSelf(m identity.Member) (identity.Roster, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next, err := p.r.Remove(p.keys, m.Name)
	if err == nil {
		p.r = next
	}
	return next, err
}

func (p *leaveProfile) RemoveSignedSelf(m identity.Member, request identity.LeaveRequest) (identity.Roster, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next, err := p.r.ConfirmLeave(p.keys, m, request)
	if err == nil {
		p.r = next
	}
	return next, err
}

func (p *leaveProfile) RecordLeave(next identity.Roster) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := next.VerifySuccessor(p.r); err != nil {
		return err
	}
	if _, ok := next.Find(p.keys.Device.ID()); ok {
		return errors.New("member still active")
	}
	p.r = next
	return nil
}

func (p *leaveProfile) current() identity.Roster {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.r
}

func TestLeaveWithOfflineOwner(t *testing.T) {
	testAuthenticatedLeave(t, false)
}

func TestSharedCreatorLeave(t *testing.T) {
	testAuthenticatedLeave(t, true)
}

func testAuthenticatedLeave(t *testing.T, shared bool) {
	t.Helper()
	seed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := seed.Addr().String()
	seed.Close()
	device := func(name, address string) identity.Keys {
		k, err := identity.Generate(name, address)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	owner, delegate, guest := device("owner", ""), device("delegate", addr), device("guest", "")
	var r identity.Roster
	if shared {
		// The creator is the departing device. The signer is a peer with
		// no explicit grant and the third member stays offline.
		r, err = identity.CreateShared(guest)
	} else {
		r, err = identity.Create(owner)
	}
	if err != nil {
		t.Fatal(err)
	}
	creator, other := owner, guest
	if shared {
		creator, other = guest, owner
	}
	for _, k := range []identity.Keys{delegate, other} {
		r, err = r.Invite(creator, k.Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	if !shared {
		r, err = r.Grant(owner, delegate.Device.ID(), []string{"leave"}, time.Now().Add(time.Hour), false)
		if err != nil {
			t.Fatal(err)
		}
	}
	setup := func(k identity.Keys) (*Runtime, *network.Node, *leaveProfile) {
		n, err := network.Start(t.Context(), k, r, network.Options{Loopback: true, Family: "4"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Close)
		p := &leaveProfile{keys: k, r: r}
		rt, err := NewWithMembership(t.Context(), n, r, t.TempDir(), p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rt.Close() })
		return rt, n, p
	}
	_, _, signer := setup(delegate)
	rt, n, receiver := setup(guest)
	target, _ := r.Find(delegate.Device.ID())
	client := n.MemberClient(target)
	defer client.CloseIdleConnections()
	client.Timeout = 12 * time.Second
	submit := func(body []byte) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, "https://norain.invalid/membership/self", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode < 400 {
			t.Fatalf("unexpected success from invalid self-removal: %d", res.StatusCode)
		}
	}
	submit(nil)
	wrong, _ := json.Marshal(delegate.Leave(r))
	submit(wrong)
	if signer.current().Version != r.Version {
		t.Fatal("an invalid request changed the signed table")
	}
	original, _ := json.Marshal(guest.Leave(r))
	if _, err := rt.Do(t.Context(), Request{Action: "leave"}); err != nil {
		t.Fatal(err)
	}
	updated := receiver.current()
	if updated.Version != r.Version+1 || !bytes.Equal(signer.current().Signature, updated.Signature) {
		t.Fatal("departing member and delegate did not record the same successor")
	}
	if _, ok := updated.Find(guest.Device.ID()); ok {
		t.Fatal("guest remains enrolled")
	}
	if updated.Owner() != creator.Device.ID() || updated.Shared() != shared {
		t.Fatal("departure changed the network identity or governance mode")
	}
	submit(original)
	if signer.current().Version != updated.Version {
		t.Fatal("the same departure was signed twice")
	}
}

func TestLastSharedMemberCannotLeave(t *testing.T) {
	k, err := identity.Generate("Last", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := identity.CreateShared(k)
	if err != nil {
		t.Fatal(err)
	}
	n, err := network.Start(t.Context(), k, r, network.Options{Loopback: true, Family: "4"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	p := &leaveProfile{keys: k, r: r}
	rt, err := NewWithMembership(t.Context(), n, r, t.TempDir(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	_, err = rt.Do(t.Context(), Request{Action: "leave"})
	if err == nil || !strings.Contains(err.Error(), "解散") || strings.Contains(err.Error(), "转移") {
		t.Fatalf("last member should be offered dissolution: %v", err)
	}
	if p.current().Version != r.Version {
		t.Fatal("last member left the network without explicit dissolution")
	}
}
