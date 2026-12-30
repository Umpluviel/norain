package proxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"norain.local/norain/internal/identity"
)

// An exit proposal is deliberately not a remote command. The delegate receives
// no grant or endpoint credentials. The active exit owner reviews the exact
// signed request locally and must explicitly approve its configuration digest.
type ExitAccess struct {
	Action, Actor, Target, Owner string
	Provider                     string
	Version                      uint64
	Roster                       []byte
	Issued                       int64
	Signature                    []byte
}

type AccessDecision struct {
	Action, Actor, Target, Owner string
	Provider                     string `json:",omitempty"`
	Version                      uint64
	Issued                       int64
	Approved                     time.Time
}

type AccessReview struct {
	AccessDecision
	ActorName, TargetName, ExitName, Digest string
}

func (s ExitAccess) body() []byte {
	s.Signature = nil
	b, _ := json.Marshal(s)
	return append([]byte("norain/exit-access/1\x00"), b...)
}

func SignExitAccess(k identity.Keys, r identity.Roster, action, target, provider string) (ExitAccess, error) {
	if err := k.Validate(); err != nil {
		return ExitAccess{}, err
	}
	if provider == "" && !r.Shared() {
		provider = r.Owner()
	}
	s := ExitAccess{Actor: k.Device.ID(), Owner: r.Owner(), Provider: provider, Target: target, Version: r.Version, Roster: r.Signature, Issued: time.Now().UnixNano(), Action: action}
	s.Signature = ed25519.Sign(k.Signer(), s.body())
	if _, err := s.verify(r); err != nil {
		return ExitAccess{}, err
	}
	return s, nil
}

func (s ExitAccess) verify(r identity.Roster) (AccessReview, error) {
	actor, ok := r.Find(s.Actor)
	target, found := r.Find(s.Target)
	if s.Owner != r.Owner() || s.Version != r.Version || !bytes.Equal(s.Roster, r.Signature) {
		return AccessReview{}, errors.New("申请对应的网络或成员表已变化，请重新签发")
	}
	// Shared networks retain the original network fingerprint after the
	// founder leaves. Always bind approval to a current provider, never
	// implicitly to that fingerprint.
	if _, exists := r.Find(s.Provider); !exists || (!r.Shared() && s.Provider != s.Owner) {
		return AccessReview{}, errors.New("请用 -provider 指定当前出口设备完整指纹。单独建网者模式只允许建网者出口")
	}
	if !ok || s.Actor == s.Provider || !r.Allows(s.Actor, "exit") {
		return AccessReview{}, errors.New("申请人不具备出口申请资格，或申请人与审批设备相同")
	}
	if !found || s.Target == s.Provider || (!r.Shared() && s.Target == s.Actor) || (s.Action != "grant" && s.Action != "revoke") {
		return AccessReview{}, errors.New("申请的目标成员或操作不适用")
	}
	if age := time.Since(time.Unix(0, s.Issued)); age < -time.Minute || age > 30*time.Minute {
		return AccessReview{}, errors.New("申请超过 30 分钟有效期或时间异常，请检查时钟并重新签发")
	}
	if key := actor.Public(); len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, s.body(), s.Signature) {
		return AccessReview{}, errors.New("出口申请签名无效")
	}
	return AccessReview{AccessDecision: AccessDecision{Action: s.Action, Actor: s.Actor, Target: s.Target, Provider: s.Provider, Owner: s.Owner, Version: s.Version, Issued: s.Issued}, ActorName: actor.Name, TargetName: target.Name}, nil
}

func (p *Provider) ReviewExitAccess(s ExitAccess, approve string) (AccessReview, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	old := p.cfg
	if p.me.ID() != s.Provider || p.stop == nil || old.Port == 0 || old.WholeNetwork {
		return AccessReview{}, errors.New("仅可在申请指定的出口设备本机审批，请先启动出口并选择按成员授权")
	}
	view, err := s.verify(p.roster)
	if err != nil {
		return AccessReview{}, err
	}
	if len(old.AccessHistory) > 0 && s.Issued <= old.AccessHistory[len(old.AccessHistory)-1].Issued {
		return AccessReview{}, errors.New("已审批此申请或有更新的审批，请重新签发")
	}
	_, already := old.Members[s.Target]
	if (s.Action == "grant") == already {
		return AccessReview{}, errors.New("目标成员的现有授权状态无需此变更")
	}
	if s.Action == "revoke" && len(old.Members) == 1 && old.Public.Host == "" {
		return AccessReview{}, errors.New("最后一名成员须由本机直接撤销整个出口，或先授权其他成员")
	}
	body, err := json.Marshal(struct {
		Request ExitAccess
		Current Config
	}{s, old})
	if err != nil {
		return AccessReview{}, err
	}
	digest := sha256.Sum256(body)
	view.Digest = hex.EncodeToString(digest[:])
	view.ExitName = old.Name
	if approve == "" {
		return view, nil
	}
	if approve != view.Digest {
		return AccessReview{}, errors.New("申请或出口设置已变更，请重新核对审批摘要")
	}
	next := old
	next.Version = p.roster.Version
	next.Members = maps.Clone(old.Members)
	if s.Action == "grant" {
		if next.Members == nil {
			next.Members = map[string]Grant{}
		}
		next.Members[s.Target] = Grant{rand.Text(), rand.Text()}
	} else {
		delete(next.Members, s.Target)
	}
	view.Approved = time.Now().UTC()
	next.AccessHistory = append(slices.Clone(old.AccessHistory[max(0, len(old.AccessHistory)-31):]), view.AccessDecision)
	if err := p.replaceConfigLocked(next, old); err != nil {
		return AccessReview{}, err
	}
	return view, nil
}
