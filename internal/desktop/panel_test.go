package desktop

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDesktopNetworkAndFiles(t *testing.T) {
	root := t.TempDir()
	owner := controller{lifetime: context.Background()}
	member := controller{lifetime: context.Background()}
	defer func() {
		if err := owner.close(); err != nil {
			t.Error(err)
		}
	}()
	defer func() {
		if err := member.close(); err != nil {
			t.Error(err)
		}
	}()
	host := initial(filepath.Join(root, "建网"), "")
	host.Bind = "127.0.0.1"
	host.Device = "hub"
	host.Member = "desk"
	host.Page = "files"
	host.InviteFile = filepath.Join(root, "临时邀请.nri")
	act := func(c *controller, f input, action, expect string) view {
		t.Helper()
		v := c.update(action, f)
		if !strings.Contains(v.Notice, expect) {
			t.Fatalf("%s: %s", action, v.Notice)
		}
		return v
	}
	act(&owner, host, "create", "已建网")
	act(&owner, host, "host", "已启动")
	host.Locator = "hub@" + owner.node.address
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, host.InvitePort, _ = net.SplitHostPort(ln.Addr().String())
	ln.Close()
	act(&owner, host, "invite", "邀请文件已生成")
	f := initial(filepath.Join(root, "新成员"), "")
	f.InviteFile = host.InviteFile
	f.Peer = "hub"
	f.Page = "files"
	act(&member, f, "join", "已加入")
	act(&member, f, "start", "已启动")
	f.Page, host.Page = "permissions", "permissions"
	f.Scope, f.TTL = "members", "60"
	ask := act(&member, f, "permissions:request", "已向 hub 申请成员管理")
	if len(ask.Mine) != 1 || !strings.Contains(ask.Mine[0].Label, "待审批") {
		t.Fatal("missing request", ask.MineHint)
	}
	inbox := owner.update("refresh", host)
	if len(inbox.Decisions) != 1 {
		t.Fatal("missing decision", inbox.DecisionHint)
	}
	host.Decision = inbox.Decisions[0]
	act(&owner, host, "permissions:approve", "已更新权限")
	if !strings.Contains(member.update("refresh", f).Mine[0].Label, "生效中") {
		t.Fatal("not approved")
	}
	f.Page = "members"
	if !strings.Contains(member.update("refresh", f).MemberHint, "暂无") {
		t.Fatal("member access")
	}
	act(&owner, host, "permissions:revoke", "已更新权限")
	if !strings.Contains(member.update("refresh", f).MemberHint, "POLICY_DENIED") {
		t.Fatal("member still allowed")
	}
	f.Page = "permissions"
	if !strings.Contains(member.update("refresh", f).Mine[0].Label, "已撤销") {
		t.Fatal("missing revocation")
	}
	host.Page, f.Page = "files", "files"
	act(&member, f, "files:file_write", "已申请")
	v := owner.update("refresh", host)
	if len(v.Grants) != 1 || !strings.Contains(v.Grants[0].Label, "file_write") {
		t.Fatal(v)
	}
	host.Grant = v.Grants[0].ID
	act(&owner, host, "files:approve", "权限已更新")
	f.Paths = filepath.Join(root, "光谱.csv")
	if err = os.WriteFile(f.Paths, []byte("a,b\n1,2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	act(&member, f, "files:queue", "已加入 1 项")
	for deadline := time.Now().Add(10 * time.Second); ; {
		v = owner.update("refresh", host)
		if len(v.Tasks) == 1 && strings.Contains(v.Tasks[0].Label, "已接收") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receipt", v)
		}
		time.Sleep(50 * time.Millisecond)
	}
	act(&owner, host, "files:revoke", "权限已更新")
	host.Page = "members"
	find := func(v view, id string) memberRow {
		t.Helper()
		for _, m := range v.Members {
			if m.ID == id {
				return m
			}
		}
		t.Fatal("member unavailable", id, v.MemberHint)
		return memberRow{}
	}
	host.Selected = find(owner.update("refresh", host), "desk")
	if host.Selected.State != "已登记" {
		t.Fatal("live state", host.Selected.State)
	}
	act(&owner, host, "members:remove", "已移出")
	host.Selected = find(owner.update("refresh", host), "desk")
	if !host.Selected.Removed {
		t.Fatal("removal missing")
	}
	host.InviteFile = filepath.Join(root, "再次邀请.nri")
	act(&owner, host, "members:reinvite", "邀请文件已生成")
	replacement := controller{lifetime: t.Context()}
	defer replacement.close()
	fresh := initial(filepath.Join(root, "重新加入"), "")
	fresh.InviteFile = host.InviteFile
	act(&replacement, fresh, "join", "已加入")
	after := owner.update("refresh", host)
	if len(after.Members) != 3 || !find(after, "desk").Replaced {
		t.Fatal("replacement missing")
	}

}
