package app

import (
	"bytes"
	"encoding/json"
	"errors"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/proxy"
)

// Only the authenticated local control API may enter this method. Its caller
// holds the profile writer lock and passes the latest on-disk signed roster.
func (a *Runtime) ExitAccess(r identity.Roster, q Request) (string, error) {
	a.change.Lock()
	defer a.change.Unlock()
	_, member := r.Find(a.me.ID())
	if a.ctx.Err() != nil || !member || (!r.Shared() && a.me.ID() != r.Owner()) || !bytes.Equal(a.r.Signature, r.Signature) || r.Version != a.r.Version {
		return "", errors.New("请在当前出口设备上审批，并等待本机成员表更新完成")
	}
	if q.Action == "access-history" {
		rows := a.provider.Config().AccessHistory
		if rows == nil {
			rows = []proxy.AccessDecision{}
		}
		b, e := json.MarshalIndent(rows, "", "  ")
		return string(b), e
	}
	var s proxy.ExitAccess
	if q.Action != "access-review" || len(q.Rules) > 8192 || json.Unmarshal([]byte(q.Rules), &s) != nil {
		return "", errors.New("签名申请文件无效")
	}
	view, e := a.provider.ReviewExitAccess(s, q.ID)
	if e != nil {
		return "", e
	}
	b, e := json.Marshal(view)
	return string(b), e
}
