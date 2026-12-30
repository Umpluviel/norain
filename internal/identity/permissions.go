package identity

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"time"
)

func knownScope(scope string) bool {
	switch scope {
	case "invite", "remove", "leave", "exit":
		return true
	}
	return false
}

func permits(grant AuditEntry, scope string, at time.Time) bool {
	return slices.Contains(grant.Scopes, scope) && (grant.Expires.IsZero() || at.Before(grant.Expires))
}

// Revocation and narrowing are transitive. Rejoining with the same device
// key must not bring back a previous grant or the grants it issued.
func drop(grants map[string]AuditEntry, id string) {
	delete(grants, id)
	for child, entry := range grants {
		if entry.Actor == id {
			drop(grants, child)
		}
	}
}

func (c change) checkParameters() error {
	if (c.Action == "invite") != (c.Invitation != nil) || (c.Action == "leave") != (c.Leave != nil) ||
		c.Action != "delegate" && (len(c.Scopes) != 0 || !c.Expires.IsZero() || c.Redelegate) {
		return errors.New("管理操作参数不匹配")
	}
	return nil
}

func (r *Roster) applyChange(c change, grants map[string]AuditEntry, shared bool) error {
	denied := errors.New("没有相应管理权限，或授权已过期")
	// evaluate has already verified that the actor is a current member.
	if shared && (c.Action == "delegate" || c.Action == "revoke" || c.Action == "transfer") {
		return errors.New("全员共管网络不支持委派、撤销管理权限或转移建网权")
	}
	owner := shared || c.Actor == r.Owner()
	grant := grants[c.Actor]
	if err := c.checkParameters(); err != nil {
		return err
	}
	if c.Action == "invite" {
		if !owner && !permits(grant, "invite", c.At) {
			return denied
		}
		return r.addMember(*c.Invitation, c.Target, c.Version, c.Host)
	}
	idx := slices.IndexFunc(r.Members, func(m Member) bool { return m.ID() == c.Target })
	if shared && len(r.Members) == 1 && (c.Action == "remove" || c.Action == "leave") {
		return errors.New("只剩一个成员，请直接解散网络")
	}
	if idx < 0 {
		return errors.New("目标不在有效成员名单中")
	}
	if c.Action != "dissolve" {
		if !shared && idx == 0 {
			return errors.New("建网者不能退出或被移除")
		}
		if c.Actor == c.Target {
			return errors.New("不能对自己执行此操作，退出网络请由其他有权限的成员确认")
		}
	}
	current, hasGrant := grants[c.Target]
	switch c.Action {
	case "delegate":
		if len(c.Scopes) == 0 || !c.Expires.IsZero() && !c.Expires.After(c.At) {
			return errors.New("授权范围或有效期无效")
		}
		if !owner && (!grant.Redelegate || hasGrant && current.Actor != c.Actor ||
			!grant.Expires.IsZero() && (c.Expires.IsZero() || c.Expires.After(grant.Expires))) {
			return denied
		}
		for i, scope := range c.Scopes {
			if !knownScope(scope) || i > 0 && scope <= c.Scopes[i-1] {
				return errors.New("未知或重复的授权范围")
			}
			if !owner && !permits(grant, scope, c.At) {
				return denied
			}
		}
		drop(grants, c.Target)
		grants[c.Target] = c.AuditEntry
	case "revoke":
		if !hasGrant {
			return errors.New("目标成员没有可撤销的授权")
		}
		if !owner && (current.Actor != c.Actor || !grant.Redelegate || !grant.Expires.IsZero() && !c.At.Before(grant.Expires)) {
			return denied
		}
		drop(grants, c.Target)
	case "leave", "remove":
		if !owner && !permits(grant, c.Action, c.At) {
			return denied
		}
		if c.Action == "leave" && !r.validLeave(r.Members[idx], *c.Leave) {
			return errors.New("退网申请签名无效")
		}
		if c.Action == "remove" && !owner && hasGrant && current.Actor != c.Actor {
			return denied
		}
		drop(grants, c.Target)
		r.Members = slices.Delete(r.Members, idx, idx+1)
	case "transfer":
		if !owner {
			return denied
		}
		r.Members[0], r.Members[idx] = r.Members[idx], r.Members[0]
		r.Members[0].IP, r.Members[idx].IP = r.Members[idx].IP, r.Members[0].IP
		clear(grants)
	case "dissolve":
		if !owner || c.Target != c.Actor {
			return denied
		}
		r.Members = nil
		clear(grants)
	default:
		return errors.New("未知管理操作")
	}
	return nil
}

func (r *Roster) addMember(q Request, target string, version uint64, host byte) error {
	if err := q.Validate(); err != nil {
		return err
	}
	if target != q.Device.ID() || len(r.Members) >= 254 {
		return errors.New("申请指纹无效或网络已满")
	}
	ip := Subnet.Addr().Next()
	pub := q.Device.Public()
	for _, m := range r.Members {
		if q.Device.Name == m.Name || bytes.Equal(q.Device.WireKey, m.WireKey) || bytes.Equal(pub, m.Public()) {
			return errors.New("重复的成员身份或名称")
		}
	}
	for {
		if _, found := r.ByIP(ip); !found {
			break
		}
		ip = ip.Next()
	}
	if host != 0 {
		if host == 255 {
			return errors.New("共管邀请的虚拟地址无效")
		}
		preferred := Subnet.Addr().As4()
		preferred[3] = host
		addr := netip.AddrFrom4(preferred)
		if _, occupied := r.ByIP(addr); !occupied {
			ip = addr
		}
	}
	r.Members = append(r.Members, Member{Device: q.Device, IP: ip, Joined: version})
	return nil
}
