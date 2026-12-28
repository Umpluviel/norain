package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"norain.local/norain/internal/identity"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrivateKeysAndRejoin(t *testing.T) {
	dir := t.TempDir()
	owner, _ := identity.Generate("A", "")
	peer, _ := identity.Generate("B", "")
	r, _ := identity.Create(owner)
	r, _ = r.Invite(owner, peer.Request())
	m, e := New(t.Context(), dir, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "device.key"), []byte("test"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Send(r.Members[1], []string{dir}); e == nil {
		t.Fatal("local key in offer")
	}
	m.jobs["example"] = &Job{Peer: peer.Device.ID(), Version: r.Version, Progress: Progress{State: "running"}}
	if e = m.Bind(r, r.Members[0]); e != nil || m.jobs["example"].State != "running" {
		t.Fatal("valid job cancelled", e)
	}
	r, _ = r.Remove(owner, "B")
	r, _ = r.Invite(owner, peer.Request())
	if e = m.Bind(r, r.Members[0]); e != nil || m.jobs["example"].State != "cancelled" {
		t.Fatal("old offer restored", e)
	}
}
func TestResume(t *testing.T) {
	dir := t.TempDir()
	key, _ := identity.Generate("phone", "")
	r, _ := identity.Create(key)
	peer := r.Members[0]
	receiver, e := New(t.Context(), dir, nil)
	if e != nil {
		t.Fatal(e)
	}
	data := bytes.Repeat([]byte{0x21, 0x05}, Chunk)
	offer := Offer{ID: "0123456789abcdef0123456789abcdef", Files: []Entry{{Name: "a/file", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}}}
	req := func(method string, body []byte, offset int) Progress {
		r := httptest.NewRequest(method, "/files/"+offer.ID, bytes.NewReader(body))
		r.Header.Set("If-Match", fmt.Sprintf("\"0-%d\"", offset))
		p, e := receiver.receive(peer, httptest.NewRecorder(), r)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	msg, _ := json.Marshal(offer)
	if req("POST", msg, 0).State != "pending" {
		t.Fatal()
	}
	if req("PUT", data[:Chunk], 0).Offset != 0 {
		t.Fatal("received before consent")
	}
	if e = receiver.Action(offer.ID, "accept", dir); e != nil {
		t.Fatal(e)
	}
	if req("PUT", data[:Chunk], 0).Offset != Chunk {
		t.Fatal()
	}
	if e = receiver.Action(offer.ID, "pause", ""); e != nil {
		t.Fatal(e)
	}
	receiver, e = New(t.Context(), dir, nil)
	if e != nil {
		t.Fatal(e)
	}
	if req("GET", nil, 0).Offset != Chunk {
		t.Fatal("offset lost")
	}
	if e = receiver.Action(offer.ID, "resume", ""); e != nil {
		t.Fatal(e)
	}
	if req("PUT", data[Chunk:], Chunk).State != "completed" {
		t.Fatal(receiver.List())
	}
	result, e := os.ReadFile(filepath.Join(receiver.List()[0].Folder, "a", "file"))
	if e != nil || !bytes.Equal(result, data) {
		t.Fatal(e)
	}
	for _, s := range []string{"../bad", "/bad", "a/../../dir", "a\\b", "C:/outside", ".norain-part"} {
		if validName(s) {
			t.Fatal(s)
		}
	}
}

type redirect struct{ server string }

func (r redirect) RoundTrip(q *http.Request) (*http.Response, error) {
	q.URL.Scheme = "http"
	q.URL.Host = r.server
	return http.DefaultTransport.RoundTrip(q)
}
func TestDirectory(t *testing.T) {
	key, _ := identity.Generate("phone", "")
	r, _ := identity.Create(key)
	peer := r.Members[0]
	dir := t.TempDir()
	dest := t.TempDir()
	recv, _ := New(t.Context(), dest, nil)
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { recv.Handle(peer, w, r) }))
	defer h.Close()
	cli := &http.Client{Transport: redirect{h.Listener.Addr().String()}}
	sender, _ := New(t.Context(), dir, func(string) *http.Client { return cli })
	os.MkdirAll(filepath.Join(dir, "folder", "empty"), 0700)
	data := bytes.Repeat([]byte("norain"), 250000)
	os.WriteFile(filepath.Join(dir, "folder", "a"), data, 0600)
	os.WriteFile(filepath.Join(dir, "zero"), nil, 0600)
	id, e := sender.Send(peer, []string{filepath.Join(dir, "folder"), filepath.Join(dir, "zero")})
	if e != nil {
		t.Fatal(e)
	}
	end := time.Now().Add(8 * time.Second)
	for time.Now().Before(end) {
		if a := recv.List(); len(a) == 1 && a[0].State == "pending" {
			if e = recv.Action(id, "accept", dest); e != nil {
				t.Fatal(e)
			}
		}
		if sender.List()[0].State == "completed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if sender.List()[0].State != "completed" {
		t.Fatal(sender.List(), recv.List())
	}
	f, e := os.Open(filepath.Join(recv.List()[0].Folder, "folder", "a"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	if !bytes.Equal(data, b) {
		t.Fatal("corrupt")
	}
}
