package nrp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"norain.local/norain/internal/config"
)

type Settings struct {
	Port    int      `json:"network.listen_port"`
	TTL     int      `json:"network.directory_ttl"`
	Blocked []string `json:"policy.blocked_devices"`
}

func (v Settings) validate(n *Node) error {
	if v.Port != 0 && (v.Port < 1024 || v.Port > 65535) || v.TTL < 30 || v.TTL > 3600 || !n.IsServer() && v.TTL != 60 || v.Blocked == nil {
		return errors.New("INVALID_SETTINGS")
	}
	for i, device := range v.Blocked {
		if !ValidDeviceID(device) || device == n.Device || i > 0 && device <= v.Blocked[i-1] {
			return errors.New("INVALID_SETTINGS")
		}
	}
	return nil
}

func candidate(n *Node, values config.Values) (Settings, error) {
	if len(values) != len(config.Schema) {
		return Settings{}, errors.New("INVALID_SETTINGS")
	}
	for _, key := range values.Diff(config.Defaults()) {
		switch key {
		case "network.listen_port", "network.directory_ttl", "policy.blocked_devices":
		default:
			return Settings{}, config.Invalid{Field: key, Reason: "当前版本无法应用此变更，未写入任何字段"}
		}
	}
	port, pok := values["network.listen_port"].(int64)
	ttl, tok := values["network.directory_ttl"].(int64)
	blocked, bok := values["policy.blocked_devices"].([]string)
	if !pok || !tok || !bok {
		return Settings{}, errors.New("INVALID_SETTINGS")
	}
	v := Settings{Port: int(port), TTL: int(ttl), Blocked: slices.Clone(blocked)}
	return v, v.validate(n)
}

type change struct {
	Op       string    `json:"operation_id"`
	Action   string    `json:"action"`
	Digest   string    `json:"intent"`
	Time     time.Time `json:"at"`
	Revision int       `json:"revision"`
	Changed  []string  `json:"changed"`
}
type state struct {
	Owner    string    `json:"owner"`
	Current  Settings  `json:"current"`
	Previous *Settings `json:"previous,omitempty"`
	Revision int       `json:"revision"`
	History  []change  `json:"history"`
}

func (n *Node) settingsPath() string { return filepath.Join(n.Home, "settings.json") }

func (n *Node) readSettingsForMigration() (state, bool, error) {
	_, err := os.Stat(n.settingsPath())
	if errors.Is(err, os.ErrNotExist) {
		return state{}, false, nil
	}
	if err != nil {
		return state{}, false, err
	}
	s, err := n.readState()
	if err != nil {
		return state{}, false, err
	}
	return s, true, nil
}

func (n *Node) saveSettingsState(s state) error {
	return Save(n.settingsPath(), s)
}
func (n *Node) readState() (state, error) {
	var s state
	f, err := os.Open(n.settingsPath())
	if os.IsNotExist(err) {
		return state{Owner: n.Fingerprint, Current: Settings{TTL: 60, Blocked: []string{}}, History: []change{}}, nil
	}
	if err != nil {
		return s, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 2<<20))
	if err != nil {
		return s, err
	}
	if checkValue(json.NewDecoder(bytes.NewReader(b)), 0) != nil {
		return state{}, errors.New("INVALID_SETTINGS")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if len(b) >= 2<<20 || dec.Decode(&s) != nil || dec.Decode(&struct{}{}) != io.EOF || !n.certificateOwnerMatches(s.Owner) || s.Current.validate(n) != nil || s.Previous != nil && s.Previous.validate(n) != nil || s.Revision < 0 || len(s.History) > 4096 {
		return state{}, errors.New("INVALID_SETTINGS")
	}
	seen := map[string]bool{}
	revision := 0
	for _, h := range s.History {
		if len(h.Changed) > 0 {
			revision++
		}
		if !operationPattern.MatchString(h.Op) || seen[h.Op] || h.Revision != revision || len(h.Digest) != 64 || h.Action != "apply" && h.Action != "rollback" {
			return state{}, errors.New("INVALID_SETTINGS")
		}
		seen[h.Op] = true
	}
	if revision != s.Revision {
		return state{}, errors.New("INVALID_SETTINGS")
	}
	return s, nil
}

// Verify the prospective listener and certificate before publishing the snapshot.
func checkListener(n *Node, v Settings) error {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(Host), Port: v.Port})
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	addr := Address{Device: n.Device, Host: Host, Port: listener.Addr().(*net.TCPAddr).Port}
	s := Service{healthOnly: true, node: n, address: addr, settings: v}
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err == nil {
			s.handle(raw, func() {})
		}
	}()
	_, err = Call(n, addr, Object{"action": "status"})
	listener.Close()
	<-done
	return err
}

var operationPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func (n *Node) Configure(action string, values config.Values, op string, dry bool) (Object, error) {
	if op == "" {
		op = ID()
	}
	if !operationPattern.MatchString(op) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if action != "show" && action != "apply" && action != "rollback" {
		return nil, errors.New("UNSUPPORTED")
	}
	if !dry && action != "show" {
		lock, err := lockNode(filepath.Join(n.Home, "runtime.lock"))
		if err != nil {
			return nil, err
		}
		defer lock.Close()
	}
	s, err := n.readState()
	if err != nil {
		return nil, err
	}
	if action == "show" {
		return Object{"device": n.Device, "settings": s.Current, "revision": s.Revision, "history": s.History, "rollback_available": s.Previous != nil}, nil
	}
	var next Settings
	if action == "apply" {
		next, err = candidate(n, values)
		if err != nil {
			return nil, err
		}
	}
	intent, _ := json.Marshal(next)
	digest := fmt.Sprintf("%x", sha256.Sum256(intent))
	for _, h := range s.History {
		if h.Op == op {
			if h.Action != action || h.Digest != digest {
				return nil, errors.New("OPERATION_CONFLICT")
			}
			return Object{"operation_id": op, "replayed": true, "revision": h.Revision, "current_revision": s.Revision, "applied": false}, nil
		}
	}
	if action == "rollback" {
		if s.Previous == nil {
			return nil, errors.New("NO_ROLLBACK")
		}
		next = *s.Previous
	}
	changed := []string{}
	if next.Port != s.Current.Port {
		changed = append(changed, "network.listen_port")
	}
	if next.TTL != s.Current.TTL {
		changed = append(changed, "network.directory_ttl")
	}
	if !slices.Equal(next.Blocked, s.Current.Blocked) {
		changed = append(changed, "policy.blocked_devices")
	}
	result := Object{"operation_id": op, "applied": false, "changed": changed, "revision": s.Revision, "preview": dry, "effective": "next_start"}
	if dry {
		return result, nil
	}
	if len(s.History) >= 4096 {
		return nil, errors.New("HISTORY_FULL")
	}
	if len(changed) > 0 {
		if err = checkListener(n, next); err != nil {
			return nil, err
		}
		old := s.Current
		s.Previous = &old
		s.Current = next
		s.Revision++
		if action == "rollback" {
			s.Previous = nil
		}
		result["applied"] = true
		result["revision"] = s.Revision
	}
	s.History = append(s.History, change{op, action, digest, time.Now().UTC(), s.Revision, changed})
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil || len(data) >= 2<<20 {
		return nil, errors.New("HISTORY_FULL")
	}
	if err = Save(n.settingsPath(), s); err != nil {
		return nil, err
	}
	return result, nil
}
