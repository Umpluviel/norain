package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The first governance operation commits to the last owner-signed legacy
// snapshot. Each subsequent signature commits to its immediate predecessor.
// An old reader cannot mistake an action signature for a legacy signature.
type Authority struct {
	Base    legacyRoster
	Changes []change
	Shared  bool `json:",omitempty"`
}

type legacyRoster struct {
	Version   uint64
	Members   []Member
	Signature []byte
}

func (a *Authority) baseRoster() Roster {
	return Roster{Version: a.Base.Version, Members: slices.Clone(a.Base.Members), Signature: a.Base.Signature}
}

// Shared mode is fixed by the founding signature, never by a later vote or
// a local preference. Legacy clients must reject even the first snapshot.
func (r Roster) Shared() bool { return r.Authority != nil && r.Authority.Shared }

func sharedDeclaration(founder Member) []byte {
	return encoded(struct {
		Domain  string
		Founder Member
	}{"norain/shared/1", founder})
}

func CreateShared(k Keys) (Roster, error) {
	if err := k.Device.CheckCurrent(); err != nil {
		return Roster{}, err
	}
	if err := k.Validate(); err != nil {
		return Roster{}, err
	}
	member := Member{Device: k.Device, IP: Subnet.Addr().Next(), Joined: 1}
	a := &Authority{Shared: true, Base: legacyRoster{
		Version: 1, Members: []Member{member},
		Signature: ed25519.Sign(k.Signer(), sharedDeclaration(member)),
	}}
	r := a.baseRoster()
	r.Authority = a
	return r, r.Verify(k.Device.ID())
}

func verifyDeclaration(base Roster) error {
	if base.Version != 1 || len(base.Members) != 1 {
		return errors.New("共管网络必须从单个创建者的初始声明开始")
	}
	m := base.Members[0]
	if m.Joined != 1 || m.IP != Subnet.Addr().Next() || m.Validate() != nil || !ed25519.Verify(m.Public(), sharedDeclaration(m), base.Signature) {
		return errors.New("共管网络初始声明或签名无效")
	}
	return nil
}

type AuditEntry struct {
	Version               uint64
	Action, Actor, Target string
	At                    time.Time
	Scopes                []string  `json:",omitempty"`
	Expires               time.Time `json:",omitzero"`
	Redelegate            bool      `json:",omitempty"`
}

type change struct {
	AuditEntry
	Invitation *Request      `json:",omitempty"`
	Leave      *LeaveRequest `json:",omitempty"`
	Host       byte          `json:",omitempty"`
	Signature  []byte
	// Indices into the current shared invitation run. This is a compact
	// witness for the exact previous state signed by a concurrent issuer.
	Prior []uint16 `json:",omitempty"`
}

func (c change) body(previous []byte) []byte {
	c.Signature = nil
	c.Prior = nil // the signature binds the reconstructed previous state
	return encoded(struct {
		Domain   string
		Previous []byte
		Change   change
	}{"norain/authority/1", previous, c})
}

func (r Roster) RootOwner() string {
	if r.Authority != nil && len(r.Authority.Base.Members) > 0 {
		return r.Authority.Base.Members[0].ID()
	}
	return r.Owner()
}

func (r Roster) Dissolved() bool {
	if r.Authority == nil {
		return false
	}
	changes := r.Authority.Changes
	return len(changes) > 0 && changes[len(changes)-1].Action == "dissolve"
}

func (r Roster) Audit() []AuditEntry {
	var entries []AuditEntry
	if r.Authority != nil {
		for i, c := range r.Authority.Changes {
			entry := c.AuditEntry
			entry.Version = r.Authority.Base.Version + uint64(i) + 1
			entry.Scopes = slices.Clone(entry.Scopes)
			entries = append(entries, entry)
		}
	}
	return entries
}

func (r Roster) Delegations() map[string]AuditEntry {
	if r.Authority == nil {
		return nil
	}
	grants, err := r.replay()
	if err != nil {
		return nil
	}
	for id, grant := range grants {
		grant.Scopes = slices.Clone(grant.Scopes)
		grants[id] = grant
	}
	return grants
}

func (r Roster) Allows(id, scope string) bool {
	if !knownScope(scope) || id == "" || r.Dissolved() {
		return false
	}
	if r.Shared() {
		_, ok := r.Find(id)
		return ok && r.Verify(r.Owner()) == nil
	}
	if id == r.Owner() {
		return r.Verify(id) == nil
	}
	return permits(r.Delegations()[id], scope, time.Now())
}

func (r Roster) Grant(k Keys, target string, scopes []string, expires time.Time, redelegate bool) (Roster, error) {
	if _, err := expires.UTC().MarshalJSON(); err != nil {
		return Roster{}, errors.New("授权到期时间无效")
	}
	scopes = slices.Clone(scopes)
	slices.Sort(scopes)
	return r.issue(k, change{AuditEntry: AuditEntry{Action: "delegate", Target: target, Scopes: scopes, Expires: expires.UTC(), Redelegate: redelegate}})
}

func (r Roster) Revoke(k Keys, target string) (Roster, error) {
	return r.issue(k, change{AuditEntry: AuditEntry{Action: "revoke", Target: target}})
}

func (r Roster) Transfer(k Keys, target string) (Roster, error) {
	return r.issue(k, change{AuditEntry: AuditEntry{Action: "transfer", Target: target}})
}

func (r Roster) Dissolve(k Keys) (Roster, error) {
	return r.issue(k, change{AuditEntry: AuditEntry{Action: "dissolve", Target: k.Device.ID()}})
}

// A delegate allowed to acknowledge departures must not acquire the power
// to expel members. Only the departing device can sign a request for this
// exact generation of the network.
type LeaveRequest struct {
	Device    string
	Signature []byte
}

func (r Roster) leaveBody(id string) []byte {
	return encoded(struct {
		Domain, Device string
		Previous       []byte
	}{"norain/leave/1", id, r.Signature})
}

func (k Keys) Leave(r Roster) LeaveRequest {
	id := k.Device.ID()
	return LeaveRequest{id, ed25519.Sign(k.Signer(), r.leaveBody(id))}
}

func (r Roster) validLeave(m Member, req LeaveRequest) bool {
	return req.Device == m.ID() && ed25519.Verify(m.Public(), r.leaveBody(req.Device), req.Signature)
}

func (r Roster) ConfirmLeave(k Keys, m Member, req LeaveRequest) (Roster, error) {
	member, ok := r.Find(m.ID())
	if !ok || member.Joined != m.Joined || r.Verify(r.Owner()) != nil || !r.validLeave(member, req) {
		return Roster{}, errors.New("退网申请签名、成员资格或版本不匹配")
	}
	if r.Authority == nil {
		return r.Remove(k, member.Name)
	}
	return r.issue(k, change{AuditEntry: AuditEntry{Action: "leave", Target: m.ID()}, Leave: &req})
}

const maxChanges = 1024
const maxRosterSize = 500 << 10 // leave room for the message envelope within the 512 KiB frame

func (r Roster) issue(k Keys, c change) (Roster, error) {
	if err := k.Validate(); err != nil {
		return Roster{}, err
	}
	if err := r.Verify(r.Owner()); err != nil {
		return Roster{}, err
	}
	if r.Dissolved() {
		return Roster{}, errors.New("网络已经解散")
	}
	c.Actor = k.Device.ID()
	if r.Shared() && c.Action == "invite" {
		c.Host = r.preferredHost(c.Actor)
	}
	c.At = time.Now().UTC()
	c.Version = r.Version + 1
	var a Authority
	if r.Authority == nil {
		a.Base = legacyRoster{r.Version, r.Members, r.Signature}
	} else {
		a = *r.Authority
		a.Changes = slices.Clone(a.Changes)
		for _, prior := range a.Changes {
			if c.At.Before(prior.At) {
				c.At = prior.At
			}
		}
	}
	c.Signature = ed25519.Sign(k.Signer(), c.body(r.Signature))
	a.Changes = append(a.Changes, c)
	next, _, err := a.evaluate()
	if err != nil {
		return Roster{}, err
	}
	next.Authority = &a
	size := len(encoded(next))
	if size > maxRosterSize || (c.Action != "dissolve" && (size > maxRosterSize-1024 || len(a.Changes) == maxChanges)) {
		return Roster{}, errors.New("管理记录已接近容量限制，请迁移网络")
	}
	return next, nil
}

func (r Roster) replay() (map[string]AuditEntry, error) {
	// Input timestamps from network JSON may parse without being usable as
	// canonical RFC3339. Reject them before generating signed action bodies.
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, errors.New("管理记录包含无效字段")
	}
	if len(raw) > maxRosterSize {
		return nil, errors.New("成员表过大")
	}
	next, grants, err := r.Authority.evaluate()
	if err != nil {
		return nil, err
	}
	if r.Version != next.Version || !bytes.Equal(r.Signature, next.Signature) || !bytes.Equal(encoded(r.Members), encoded(next.Members)) {
		return nil, errors.New("成员表与签名管理记录不一致")
	}
	return grants, nil
}

func (a *Authority) evaluate() (Roster, map[string]AuditEntry, error) {
	if !a.Shared && len(a.Changes) == 0 || len(a.Changes) > maxChanges {
		return Roster{}, nil, errors.New("管理记录数量无效")
	}
	r := a.baseRoster()
	if a.Shared {
		if err := verifyDeclaration(r); err != nil {
			return Roster{}, nil, err
		}
	} else if err := r.Verify(r.Owner()); err != nil {
		return Roster{}, nil, err
	}
	grants := map[string]AuditEntry{}
	latest := time.Now().Add(5 * time.Minute)
	var last time.Time
	for i := 0; i < len(a.Changes); {
		c := a.Changes[i]
		if a.Shared && c.Action == "invite" {
			end := i + 1
			for end < len(a.Changes) && a.Changes[end].Action == "invite" {
				end++
			}
			var err error
			last, err = r.replayInvitations(a.Changes[i:end], last, latest)
			if err != nil {
				return Roster{}, nil, err
			}
			i = end
			continue
		}
		if len(c.Prior) != 0 || c.Host != 0 {
			return Roster{}, nil, errors.New("非共管邀请含有网段分配或并发记录")
		}
		i++
		if c.Version == 0 || c.Version != r.Version+1 || c.At.IsZero() || c.At.Before(last) || c.At.After(latest) {
			return Roster{}, nil, errors.New("管理记录版本或时间不连续，请检查系统时钟")
		}
		actor, ok := r.Find(c.Actor)
		if !ok || !ed25519.Verify(actor.Public(), c.body(r.Signature), c.Signature) {
			return Roster{}, nil, errors.New("签发人身份或管理记录签名无效")
		}
		if err := r.applyChange(c, grants, a.Shared); err != nil {
			return Roster{}, nil, fmt.Errorf("成员表 v%d: %w", c.Version, err)
		}
		r.Version, r.Signature = c.Version, c.Signature
		last = c.At
	}
	return r, grants, nil
}
