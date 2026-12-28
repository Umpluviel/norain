// Package transfer uses an authenticated HTTP stream on the mesh. The receiver
// owns the committed offset and only publishes a file after a full SHA-256 check.
package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"norain.local/norain/internal/identity"
)

const Chunk = 1 << 20
const MaxFiles = 4096

type Entry struct {
	Name, SHA256 string
	Size         int64
	Dir          bool
}
type Offer struct {
	ID    string
	Files []Entry
}
type Progress struct {
	State  string
	Index  int
	Offset int64
	Error  string
}
type Job struct {
	Offer
	Progress
	Version                         uint64
	Peer, Device, Direction, Folder string
	Sources                         []string
	Total, Done, Speed              int64
	Updated                         time.Time
}
type Manager struct {
	version uint64
	mu      sync.Mutex
	path    string
	jobs    map[string]*Job
	active  map[string]bool
	ctx     context.Context
	client  func(string) *http.Client
	slots   chan struct{}
	wg      sync.WaitGroup
}

func New(ctx context.Context, dir string, client func(string) *http.Client) (*Manager, error) {
	path := filepath.Join(dir, "transfers.json")
	jobs, e := identity.Read[map[string]*Job](path)
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	if jobs == nil {
		jobs = map[string]*Job{}
	}
	m := &Manager{path: path, jobs: jobs, ctx: ctx, client: client, slots: make(chan struct{}, 3), active: map[string]bool{}}
	for _, j := range jobs {
		j.Speed = 0
		if j.Direction == "send" && !finished(j.State) && j.State != "paused" {
			j.State = "queued"
		}
	}
	return m, nil
}

// Bind outstanding jobs to the current enrollment before accepting requests.
func (m *Manager) Bind(r identity.Roster, me identity.Member) error {
	m.version = r.Version
	changed := false
	for _, j := range m.jobs {
		if finished(j.State) {
			continue
		}
		peer, ok := r.Find(j.Peer)
		if !ok || peer.Joined > j.Version || me.Joined > j.Version {
			j.State = "cancelled"
			j.Error = "成员资格已变更，请重新发送"
			j.Updated = time.Now()
			changed = true
		}
	}
	if changed {
		return identity.Write(m.path, m.jobs)
	}
	return nil
}
func (m *Manager) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		if j.Direction == "send" && j.State == "queued" {
			m.launch(j)
		}
	}
}
func (m *Manager) Wait() {
	// After cancellation, let any operation that already passed the
	// context check finish persisting its state and registering workers.
	m.mu.Lock()
	m.mu.Unlock()
	m.wg.Wait()
}
func finished(s string) bool {
	return s == "completed" || s == "cancelled" || s == "rejected" || s == "failed"
}
func (m *Manager) save(j *Job) error { j.Updated = time.Now(); return identity.Write(m.path, m.jobs) }
func (m *Manager) List() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := make([]Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		a = append(a, *j)
	}
	slices.SortFunc(a, func(a, b Job) int { return b.Updated.Compare(a.Updated) })
	return a
}
func digest(r io.Reader) (string, error) {
	h := sha256.New()
	_, e := io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil)), e
}
func validName(s string) bool {
	if !fs.ValidPath(s) || s == "." || strings.ContainsAny(s, "\\:\x00\r\n") || len(s) > 1024 || !filepath.IsLocal(filepath.FromSlash(s)) {
		return false
	}
	for _, v := range strings.Split(s, "/") {
		if strings.HasSuffix(v, ".") || strings.HasSuffix(v, " ") || strings.HasPrefix(strings.ToLower(v), ".norain-") {
			return false
		}
	}
	return true
}
func validate(o Offer) (int64, error) {
	if len(o.ID) != 32 || len(o.Files) == 0 || len(o.Files) > MaxFiles {
		return 0, errors.New("invalid offer size")
	}
	if _, e := hex.DecodeString(o.ID); e != nil {
		return 0, e
	}
	var total int64
	names := map[string]bool{}
	for _, v := range o.Files {
		key := strings.ToLower(v.Name)
		if !validName(v.Name) || names[key] || v.Size < 0 || v.Size > 1<<50 || total > 1<<55 {
			return 0, errors.New("invalid or duplicate file name or size")
		}
		if !v.Dir {
			if b, e := hex.DecodeString(v.SHA256); e != nil || len(b) != 32 {
				return 0, errors.New("invalid SHA-256")
			}
		} else if v.Size != 0 {
			return 0, errors.New("invalid directory")
		}
		total += v.Size
		names[key] = true
	}
	if b, _ := json.Marshal(o); len(b) > 2<<20 {
		return 0, errors.New("manifest too large")
	}
	return total, nil
}
func (m *Manager) Send(to identity.Member, paths []string) (string, error) {
	var id [16]byte
	rand.Read(id[:])
	j := &Job{Version: m.version, Offer: Offer{ID: hex.EncodeToString(id[:])}, Peer: to.ID(), Device: to.Name, Direction: "send", Progress: Progress{State: "queued"}}
	var private []os.FileInfo
	for _, name := range []string{"device.key", "provider.key", "control.key"} {
		f, e := os.Stat(filepath.Join(filepath.Dir(m.path), name))
		if e == nil {
			private = append(private, f)
		} else if !os.IsNotExist(e) {
			return "", e
		}
	}
	for _, p := range paths {
		base, e := filepath.Abs(p)
		if e != nil || p == "" {
			return "", errors.New("missing source")
		}
		e = filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if len(j.Files) >= MaxFiles {
				return errors.New("too many files")
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if !d.IsDir() && !info.Mode().IsRegular() {
				return fmt.Errorf("unsupported source %s", path)
			}
			for _, f := range private {
				if os.SameFile(info, f) {
					return errors.New("选择的内容含本机 Norain 私钥或凭据，请移除后重试")
				}
			}
			rel, err := filepath.Rel(filepath.Dir(base), path)
			if err != nil {
				return err
			}
			v := Entry{Name: filepath.ToSlash(rel), Dir: d.IsDir()}
			if !v.Dir {
				f, e := os.Open(path)
				if e != nil {
					return e
				}
				defer f.Close()
				v.Size = info.Size()
				v.SHA256, e = digest(f)
				if e != nil {
					return e
				}
			}
			j.Sources = append(j.Sources, path)
			j.Files = append(j.Files, v)
			return nil
		})
		if e != nil {
			return "", e
		}
	}
	total, e := validate(j.Offer)
	if e != nil {
		return "", e
	}
	j.Total = total
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ctx.Err(); err != nil {
		return "", err
	}
	m.jobs[j.ID] = j
	if e = m.save(j); e != nil {
		delete(m.jobs, j.ID)
		return "", e
	}
	m.launch(j)
	return j.ID, nil
}
func (m *Manager) Action(id, action, folder string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ctx.Err(); err != nil {
		return err
	}
	j := m.jobs[id]
	if j == nil || finished(j.State) {
		return errors.New("inactive transfer")
	}
	old := *j
	switch action {
	case "accept":
		if j.Direction != "receive" || j.State != "pending" || folder == "" {
			return errors.New("choose a destination for a pending offer")
		}
		base, e := filepath.Abs(folder)
		if e != nil {
			return e
		}
		if e = os.MkdirAll(base, 0700); e != nil {
			return e
		}
		j.Folder = filepath.Join(base, "Norain-"+j.ID)
		if e = os.Mkdir(j.Folder, 0700); e != nil {
			*j = old
			return e
		}
		j.State = "running"
	case "reject":
		if j.Direction != "receive" || j.State != "pending" {
			return errors.New("not a pending offer")
		}
		j.State = "rejected"
	case "cancel":
		j.State = "cancelled"
	case "pause":
		if j.State == "pending" {
			return errors.New("accept or reject first")
		}
		j.State = "paused"
	case "resume":
		if j.State != "paused" {
			return errors.New("not paused")
		}
		j.State = "running"
	default:
		return errors.New("unknown action")
	}
	j.Speed = 0
	j.Error = ""
	if e := m.save(j); e != nil {
		*j = old
		return e
	}
	if j.Direction == "send" && action == "resume" {
		m.launch(j)
	}
	if action == "cancel" && j.Direction == "send" {
		go m.notifyCancel(*j)
	}
	if action == "cancel" && j.Direction == "receive" {
		removePartial(j)
	}
	return nil
}
func removePartial(j *Job) {
	if j.Folder == "" {
		return
	}
	root, e := os.OpenRoot(j.Folder)
	if e == nil {
		defer root.Close()
		_ = root.Remove(".norain-part")
	}
}
func (m *Manager) notifyCancel(j Job) {
	c := m.client(j.Peer)
	if c == nil {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "DELETE", "https://norain.invalid/files/"+j.ID, nil)
	if res, e := c.Do(req); e == nil {
		res.Body.Close()
	}
}
func (m *Manager) Handle(peer identity.Member, w http.ResponseWriter, r *http.Request) {
	p, e := m.receive(peer, w, r)
	if e != nil {
		http.Error(w, e.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(p)
}
func (m *Manager) receive(peer identity.Member, w http.ResponseWriter, r *http.Request) (Progress, error) {
	var o Offer
	var data []byte
	var e error
	id := strings.TrimPrefix(r.URL.Path, "/files/")
	switch r.Method {
	case "POST":
		if e = json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&o); e != nil {
			return Progress{}, e
		}
		if o.ID != id {
			return Progress{}, errors.New("ID mismatch")
		}
	case "PUT":
		data, e = io.ReadAll(http.MaxBytesReader(w, r.Body, Chunk))
		if e != nil {
			return Progress{}, e
		}
	case "DELETE", "GET":
	default:
		return Progress{}, errors.New("bad method")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ctx.Err(); err != nil {
		return Progress{}, err
	}
	j := m.jobs[id]
	if j == nil && r.Method == "POST" {
		total, e := validate(o)
		if e != nil {
			return Progress{}, e
		}
		pending := 0
		for _, other := range m.jobs {
			if other.Peer == peer.ID() && !finished(other.State) {
				pending++
			}
		}
		if pending >= 16 {
			return Progress{}, errors.New("too many offers")
		}
		j = &Job{Version: m.version, Offer: o, Peer: peer.ID(), Device: peer.Name, Direction: "receive", Progress: Progress{State: "pending"}, Total: total}
		m.jobs[id] = j
		if e = m.save(j); e != nil {
			delete(m.jobs, id)
			return Progress{}, e
		}
	}
	if j == nil || j.Peer != peer.ID() || j.Direction != "receive" {
		return Progress{}, errors.New("unknown transfer")
	}
	if r.Method == "POST" && !slices.Equal(o.Files, j.Files) {
		return Progress{}, errors.New("manifest mismatch")
	}
	if r.Method == "DELETE" && !finished(j.State) {
		j.State = "cancelled"
		removePartial(j)
		return j.Progress, m.save(j)
	}
	if r.Method != "PUT" || j.State != "running" {
		return j.Progress, nil
	}
	if r.Header.Get("If-Match") != fmt.Sprintf("\"%d-%d\"", j.Index, j.Offset) {
		return j.Progress, nil
	}
	if e = commit(j, data); e != nil {
		j.State = "failed"
		j.Error = "接收写入或 SHA-256 校验失败"
		j.Speed = 0
		_ = m.save(j)
		return j.Progress, nil
	}
	return j.Progress, m.save(j)
}
func commit(j *Job, data []byte) error {
	v := j.Files[j.Index]
	if int64(len(data)) > v.Size-j.Offset || (len(data) == 0 && v.Size > j.Offset) {
		return errors.New("invalid chunk")
	}
	root, e := os.OpenRoot(j.Folder)
	if e != nil {
		return e
	}
	defer root.Close()
	name := filepath.FromSlash(v.Name)
	if v.Dir {
		if e = root.MkdirAll(name, 0700); e != nil {
			return e
		}
	} else {
		if e = root.MkdirAll(filepath.Dir(name), 0700); e != nil {
			return e
		}
		const tmp = ".norain-part"
		if st, e := root.Lstat(tmp); e == nil && (!st.Mode().IsRegular() || st.Size() < j.Offset) {
			return errors.New("invalid staging file")
		}
		flags := os.O_RDWR
		if j.Offset == 0 {
			flags |= os.O_CREATE
		}
		f, e := root.OpenFile(tmp, flags, 0600)
		if e != nil {
			return e
		}
		defer f.Close()
		if e = f.Truncate(j.Offset); e != nil {
			return e
		}
		if _, e = f.WriteAt(data, j.Offset); e != nil {
			return e
		}
		if e = f.Sync(); e != nil {
			return e
		}
		j.Offset += int64(len(data))
		progress(j, j.Done+int64(len(data)))
		if j.Offset < v.Size {
			return nil
		}
		got, e := digest(f)
		if e != nil || got != v.SHA256 {
			return errors.New("bad digest")
		}
		if e = f.Close(); e != nil {
			return e
		}
		// Linking publishes without replacing a file created by another process.
		if e = root.Link(tmp, name); e != nil {
			return e
		}
		if e = root.Remove(tmp); e != nil {
			return e
		}
	}
	j.Index++
	j.Offset = 0
	if j.Index == len(j.Files) {
		j.State = "completed"
		j.Speed = 0
	}
	return nil
}
func progress(j *Job, done int64) {
	elapsed := time.Since(j.Updated).Seconds()
	if elapsed > 0 && done > j.Done {
		j.Speed = int64(float64(done-j.Done) / elapsed)
	}
	j.Done = done
}
func (m *Manager) launch(j *Job) {
	if m.active[j.ID] {
		return
	}
	m.active[j.ID] = true
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer func() {
			m.mu.Lock()
			delete(m.active, j.ID)
			if m.ctx.Err() == nil && j.State == "running" {
				m.launch(j)
			}
			m.mu.Unlock()
		}()
		m.send(j)
	}()
}
func (m *Manager) send(j *Job) {
	offered := false
	for m.ctx.Err() == nil {
		m.mu.Lock()
		state := j.State
		snapshot := *j
		m.mu.Unlock()
		if state == "paused" || finished(state) {
			return
		}
		// Idle offers and paused receivers must not monopolize upload slots.
		upload := offered && snapshot.State == "running"
		if upload {
			select {
			case m.slots <- struct{}{}:
			case <-m.ctx.Done():
				return
			}
		}
		p, e := m.step(snapshot, offered)
		if upload {
			<-m.slots
		}
		wait := false
		m.mu.Lock()
		if j.State == "paused" || finished(j.State) {
			m.mu.Unlock()
			return
		}
		if e != nil {
			j.State = "retrying"
			j.Error = e.Error()
			j.Speed = 0
			offered = false
			wait = true
		} else {
			offered = true
			if p.Index < 0 || p.Index > len(j.Files) || p.Offset < 0 || (p.Index < len(j.Files) && p.Offset > j.Files[p.Index].Size) || (p.Index == len(j.Files) && (p.State != "completed" || p.Offset != 0)) || (p.State == "completed" && p.Index != len(j.Files)) {
				j.State = "failed"
				j.Error = "invalid remote offset"
			} else {
				j.Progress = p
				if p.State == "paused" || p.State == "pending" {
					j.State = "waiting"
					wait = true
				}
				done := p.Offset
				for _, v := range j.Files[:p.Index] {
					done += v.Size
				}
				progress(j, done)
				if finished(j.State) {
					j.Speed = 0
				}
			}
		}
		if e = m.save(j); e != nil {
			j.State = "failed"
			j.Error = e.Error()
		}
		m.mu.Unlock()
		if wait {
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}
}
func (m *Manager) step(j Job, offered bool) (Progress, error) {
	c := m.client(j.Peer)
	if c == nil {
		return Progress{State: "failed", Error: "member removed"}, nil
	}
	method := "GET"
	var body io.Reader
	if !offered {
		b, _ := json.Marshal(j.Offer)
		method = "POST"
		body = bytes.NewReader(b)
	} else if j.State == "running" {
		method = "PUT"
		v := j.Files[j.Index]
		if !v.Dir {
			f, e := os.Open(j.Sources[j.Index])
			if e != nil {
				return Progress{State: "failed", Error: e.Error()}, nil
			}
			defer f.Close()
			st, e := f.Stat()
			if e != nil || st.Size() != v.Size {
				return Progress{State: "failed", Error: "source changed"}, nil
			}
			body = io.NewSectionReader(f, j.Offset, min(Chunk, v.Size-j.Offset))
		}
	}
	req, e := http.NewRequestWithContext(m.ctx, method, "https://norain.invalid/files/"+j.ID, body)
	if e != nil {
		return Progress{}, e
	}
	req.Header.Set("If-Match", fmt.Sprintf("\"%d-%d\"", j.Index, j.Offset))
	res, e := c.Do(req)
	if e != nil {
		return Progress{}, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return Progress{State: "failed", Error: res.Status}, nil
	}
	var p Progress
	e = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&p)
	return p, e
}
