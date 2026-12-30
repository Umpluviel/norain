package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"norain.local/norain/internal/identity"
)

type signedDeparture interface {
	RemoveSignedSelf(identity.Member, identity.LeaveRequest) (identity.Roster, error)
}

func (a *Runtime) confirmLeave(m identity.Member, w http.ResponseWriter, r *http.Request) {
	var next identity.Roster
	var err error
	if a.r.Authority == nil {
		if a.me.ID() != a.r.Owner() || r.ContentLength != 0 {
			http.Error(w, "owner confirmation required", http.StatusForbidden)
			return
		}
		next, err = a.membership.RemoveSelf(m)
	} else {
		signer, ok := a.membership.(signedDeparture)
		if !ok || !a.r.Allows(a.me.ID(), "leave") {
			http.Error(w, "leave authorization required", http.StatusForbidden)
			return
		}
		var request identity.LeaveRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "signed departure request required", http.StatusBadRequest)
			return
		}
		// The authenticated origin and the signed request must name the same
		// enrollment. The signer re-checks both against its latest roster on disk.
		next, err = signer.RemoveSignedSelf(m, request)
	}
	if err != nil {
		http.Error(w, "membership changed or departure rejected", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(next)
}

// One runtime corresponds to one signed roster. Pin the chosen signer for
// the entire revision: losing the response does not prove the signer failed.
type leaveAttempt struct {
	mu     sync.Mutex
	signer string
}

func (a *Runtime) leaveSigner(ctx context.Context) (string, error) {
	if a.r.Authority == nil {
		return a.r.Owner(), nil
	}
	// Replaying signatures once is enough for this immutable roster. An
	// expiring grant still needs a fresh time check at selection and signing.
	var grants map[string]identity.AuditEntry
	if !a.r.Shared() {
		grants = a.r.Delegations()
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		// Status follows roster order. Shared networks have no owner role
		// and any other reachable member may acknowledge this request.
		for _, s := range a.node.Status() {
			if s.Path == "unreachable" {
				continue
			}
			m, ok := a.r.ByIP(s.IP)
			if !ok || m.ID() == a.me.ID() {
				continue
			}
			id := m.ID()
			g := grants[id]
			if a.r.Shared() || id == a.r.Owner() || slices.Contains(g.Scopes, "leave") && (g.Expires.IsZero() || time.Now().Before(g.Expires)) {
				return id, nil
			}
		}
		select {
		case <-a.ctx.Done():
			return "", errors.New("节点正在停止")
		case <-ctx.Done():
			if a.r.Shared() {
				return "", errors.New("共管网络退网需要另一位成员在线确认，请检查连接后重试")
			}
			return "", errors.New("未找到在线建网者或有退网确认权限的成员")
		case <-ticker.C:
		}
	}
}

func (a *Runtime) leave(ctx context.Context) error {
	if a.r.Shared() {
		if len(a.r.Members) == 1 {
			return errors.New("共管网络仅剩本机，无法退网。要结束网络请确认解散，临时下线请停止节点")
		}
	} else if a.me.ID() == a.r.Owner() {
		return errors.New("建网者退出前请先转移建网权，或确认解散网络。临时下线请停止节点")
	}
	if a.membership == nil {
		return errors.New("当前节点无法保存成员表")
	}
	if !a.departure.mu.TryLock() {
		return errors.New("正在等待退网确认，请勿重复申请")
	}
	defer a.departure.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if a.departure.signer == "" {
		signer, err := a.leaveSigner(ctx)
		if err != nil {
			return err
		}
		a.departure.signer = signer
	}
	var body io.Reader
	if a.r.Authority != nil {
		data, err := json.Marshal(a.node.LeaveRequest())
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "https://norain.invalid/membership/self", body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := a.clients[a.departure.signer].Do(req)
	if err != nil {
		return errors.New("未收到退网确认，请核对连接和成员表。本次不会向其他成员重复申请")
	}
	defer res.Body.Close()
	var next identity.Roster
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&next) != nil || next.VerifySuccessor(a.r) != nil {
		return errors.New("未取得有效的退网确认，请先同步成员表")
	}
	if _, ok := next.Find(a.me.ID()); ok {
		return errors.New("成员资格仍有效")
	}
	if a.r.Authority != nil {
		history := next.Audit()
		if next.Version != a.r.Version+1 || len(history) == 0 {
			return errors.New("未取得与本次申请匹配的退网确认")
		}
		event := history[len(history)-1]
		if event.Action != "leave" || event.Target != a.me.ID() || event.Actor != a.departure.signer {
			return errors.New("退网确认与申请或授权人不匹配")
		}
	}
	return a.membership.RecordLeave(next)
}
