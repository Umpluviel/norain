// Command demo runs one isolated, single-directory loopback experiment.
package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"norain.local/norain/internal/nrp"
)

var stepNames = [...]string{
	"向 S1 登记节点", "查询对端地址", "默认拒绝未授权传输",
	"同意后直连传输数据", "接收端 SHA256 校验", "撤销同意后拒绝再传",
	"清理证书与退出线程",
}

type Step struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type Report struct {
	Server  string   `json:"server"`
	Clients []string `json:"clients"`
	Steps   []Step   `json:"steps"`
	Bytes   int      `json:"bytes"`
	SHA256  string   `json:"sha256"`
	Path    string   `json:"path"`
}

func (r *Report) step(ok bool, detail string) {
	r.Steps = append(r.Steps, Step{stepNames[len(r.Steps)], ok, detail})
}

type lab struct {
	temp          string
	s1, c1, c2    *endpoint
	dir           directory
	first, second receiver
}

type listenFunc func(network, address string) (net.Listener, error)

func (l *lab) setup(listen listenFunc) error {
	tmp, err := os.MkdirTemp("", "norain-demo-*")
	if err != nil {
		return err
	}
	l.temp = tmp
	root := filepath.Join(tmp, "identities")
	if _, err := nrp.Init(root); err != nil {
		return err
	}
	for _, spec := range []struct {
		name   string
		ep     **endpoint
		handle handler
	}{
		{"S1", &l.s1, l.dir.handle},
		{"C1", &l.c1, l.first.handle},
		{"C2", &l.c2, l.second.handle},
	} {
		node, err := nrp.Load(filepath.Join(root, spec.name))
		if err != nil {
			return err
		}
		ln, err := listen("tcp4", nrp.Host+":0")
		if err != nil {
			return fmt.Errorf("%s: %w", spec.name, err)
		}
		*spec.ep = start(node, ln, spec.handle)
	}
	return nil
}

func (l *lab) close() (serverErr, cleanupErr error) {
	for _, e := range []*endpoint{l.c2, l.c1, l.s1} {
		if e != nil {
			cleanupErr = errors.Join(cleanupErr, e.stop())
			serverErr = errors.Join(serverErr, e.acceptErr)
		}
	}
	if l.temp != "" {
		cleanupErr = errors.Join(cleanupErr, os.RemoveAll(l.temp))
	}
	return
}

func (l *lab) locate(caller, peer *endpoint) (int, error) {
	conn, err := caller.Dial("S1", l.s1.port)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	register := caller == peer
	req := nrp.Object{"action": "query", "target": peer.Device}
	if register {
		req = nrp.Object{"action": "register", "id": peer.Device, "port": peer.port}
	}
	reply, err := exchange(conn, req)
	if err != nil {
		return 0, err
	}
	id := reply.Target
	if register {
		id = reply.ID
	}
	if !reply.OK || id != peer.Device || reply.Host != nrp.Host || reply.Port != peer.port {
		return 0, fmt.Errorf("%s 的目录响应与实际监听地址不符，错误 %q", peer.Device, reply.Error)
	}
	return reply.Port, nil
}

func transfer(caller *endpoint, target string, port int, data []byte, checksum string) (response, error) {
	conn, err := caller.Dial(target, port)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()
	reply, err := exchange(conn, nrp.Object{"action": "transfer", "size": len(data), "sha256": checksum})
	if err != nil || !reply.OK {
		return reply, err
	}
	if reply.Code != "READY" {
		return response{}, fmt.Errorf("接收端未确认就绪，返回 %q", reply.Code)
	}
	return exchange(conn, data)
}

func (l *lab) check(r *Report) error {
	var details []string
	for _, c := range []*endpoint{l.c1, l.c2} {
		port, err := l.locate(c, c)
		if err != nil {
			return err
		}
		details = append(details, fmt.Sprintf("%s(TLSv1.3, port=%d)", c.Device, port))
	}
	r.step(true, fmt.Sprintf("%s 已通过 mTLS 登记至 S1(port=%d)", strings.Join(details, " 与 "), l.s1.port))
	toC2, err := l.locate(l.c1, l.c2)
	if err != nil {
		return err
	}
	toC1, err := l.locate(l.c2, l.c1)
	if err != nil {
		return err
	}
	r.step(true, fmt.Sprintf("C1 从 S1 查询到 C2=%s:%d，C2 查询到 C1=%s:%d", nrp.Host, toC2, nrp.Host, toC1))

	data := make([]byte, 65536)
	rand.Read(data)
	checksum := digest(data)
	checkDenied := func(want string) error {
		before := l.second.records()
		reply, err := transfer(l.c1, "C2", toC2, data, checksum)
		if err != nil {
			return err
		}
		if reply.OK || reply.Code != want || !slices.Equal(before, l.second.records()) {
			return fmt.Errorf("应拒绝 %s 并保持接收记录不变，实际返回 %q", want, reply.Code)
		}
		r.step(true, fmt.Sprintf("C1 经 TLSv1.3 直连 C2 被拒绝，返回 %s，未新增接收记录", want))
		return nil
	}
	if err := checkDenied("DENIED_NO_CONSENT"); err != nil {
		return err
	}
	l.second.grant("C1")
	before := l.dir.count()
	reply, err := transfer(l.c1, "C2", toC2, data, checksum)
	l.second.revoke("C1")
	if err != nil {
		return err
	}
	delta := l.dir.count() - before
	if !reply.OK || reply.Code != "ACCEPTED" || reply.Bytes != len(data) || delta != 0 {
		return fmt.Errorf("直连传输失败，返回 %q，S1 请求增量=%d", reply.Code, delta)
	}
	r.step(true, fmt.Sprintf("C2 显式同意后，C1 经 TLSv1.3 直连 C2 传输 %d 字节，S1 请求增量=%d", reply.Bytes, delta))
	if reply.SHA256 != checksum || !slices.Equal(l.second.records(), []receipt{{"C1", len(data), checksum}}) {
		return errors.New("发送数据、接收记录与回执不一致")
	}
	r.Bytes, r.SHA256 = reply.Bytes, reply.SHA256
	r.step(true, fmt.Sprintf("C2 实测接收 %d 字节，SHA256 与发送端一致 (%s...)", r.Bytes, checksum[:16]))
	return checkDenied("DENIED_REVOKED")
}

// RunDemo returns a complete seven-step report, even when setup fails.
func RunDemo() Report { return runDemo(net.Listen) }

func runDemo(listen listenFunc) Report {
	r := Report{Server: "S1", Clients: []string{"C1", "C2"}, Path: "direct"}
	var l lab
	err := l.setup(listen)
	if err == nil {
		err = l.check(&r)
	}
	serverErr, cleanupErr := l.close()
	if failure := errors.Join(serverErr, err); failure != nil {
		if len(r.Steps) < len(stepNames)-1 {
			r.step(false, failure.Error())
		} else {
			cleanupErr = errors.Join(failure, cleanupErr)
		}
	}
	for len(r.Steps) < len(stepNames)-1 {
		r.step(false, "前序步骤失败，未执行")
	}
	if cleanupErr != nil {
		r.step(false, cleanupErr.Error())
	} else {
		r.step(true, "未遗留监听、工作协程或临时证书目录")
	}
	return r
}

func writeReport(w io.Writer, r Report) int {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if encoder.Encode(r) != nil || len(r.Steps) != len(stepNames) {
		return 1
	}
	for _, step := range r.Steps {
		if !step.OK {
			return 1
		}
	}
	return 0
}

func main() { os.Exit(writeReport(os.Stdout, RunDemo())) }
