package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sync"
	"time"

	"norain.local/norain/internal/nrp"
)

const maxPayload = 2 << 20

var digestPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// The demo shares NRP's identity loading and length framing. Its small
// request vocabulary is private to the three ephemeral listeners.
type request struct {
	Action string          `json:"action"`
	ID     string          `json:"id"`
	Target string          `json:"target"`
	Port   json.RawMessage `json:"port"`
	Size   json.RawMessage `json:"size"`
	SHA256 json.RawMessage `json:"sha256"`
}

type response struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Code   string `json:"code,omitempty"`
	ID     string `json:"id,omitempty"`
	Target string `json:"target,omitempty"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	Bytes  int    `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

func exchange(conn net.Conn, message any) (response, error) {
	var reply response
	if data, ok := message.([]byte); ok {
		if err := nrp.Write(conn, data, maxPayload); err != nil {
			return reply, err
		}
	} else if err := nrp.Send(conn, message); err != nil {
		return reply, err
	}
	raw, err := nrp.Read(conn, nrp.MaxControl)
	if err != nil {
		return reply, err
	}
	err = json.Unmarshal(raw, &reply)
	return reply, err
}

type directory struct {
	mu       sync.Mutex
	ports    map[string]int
	requests int
}

func (d *directory) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.requests
}

func (d *directory) handle(_ net.Conn, sender string, req request) response {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests++
	switch req.Action {
	case "register":
		if sender != req.ID {
			return response{Error: "IDENTITY_MISMATCH"}
		}
		var port int
		if json.Unmarshal(req.Port, &port) != nil || port < 1 || port > 65535 {
			return response{Error: "INVALID_PORT"}
		}
		if d.ports == nil {
			d.ports = make(map[string]int)
		}
		d.ports[sender] = port
		return response{OK: true, ID: sender, Host: nrp.Host, Port: port}
	case "query":
		if port := d.ports[req.Target]; port != 0 {
			return response{OK: true, Target: req.Target, Host: nrp.Host, Port: port}
		}
		return response{Error: "NOT_FOUND"}
	default:
		return response{Error: "UNKNOWN_ACTION"}
	}
}

type receipt struct {
	sender string
	bytes  int
	sha256 string
}

type receiver struct {
	mu        sync.Mutex
	nextGrant uint64
	grants    map[string]uint64
	received  []receipt
}

func (p *receiver) grant(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.grants == nil {
		p.grants = make(map[string]uint64)
	}
	if p.grants[id] == 0 {
		p.nextGrant++
		p.grants[id] = p.nextGrant
	}
}

func (p *receiver) revoke(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.grants[id]; ok {
		p.grants[id] = 0
	}
}

func (p *receiver) records() []receipt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]receipt(nil), p.received...)
}

func (p *receiver) handle(conn net.Conn, sender string, req request) response {
	if req.Action != "transfer" {
		return response{Code: "UNKNOWN_ACTION"}
	}
	p.mu.Lock()
	grant, known := p.grants[sender]
	p.mu.Unlock()
	if !known {
		return response{Code: "DENIED_NO_CONSENT"}
	}
	if grant == 0 {
		return response{Code: "DENIED_REVOKED"}
	}
	var size int
	var expected string
	if json.Unmarshal(req.Size, &size) != nil || size <= 0 || size > maxPayload ||
		json.Unmarshal(req.SHA256, &expected) != nil || !digestPattern.MatchString(expected) {
		return response{Code: "INVALID_HEADER"}
	}
	if err := nrp.Send(conn, response{OK: true, Code: "READY"}); err != nil {
		return response{Code: "SEND_FAILED"}
	}
	data, err := nrp.Read(conn, maxPayload)
	if err != nil {
		return response{Code: "INVALID_FRAME"}
	}
	checksum := digest(data)
	// Never block revocation on network I/O or hashing. A renewal must not
	// retroactively authorize a request that started under an older grant.
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.grants[sender] != grant {
		return response{Code: "DENIED_REVOKED"}
	}
	if len(data) != size || checksum != expected {
		return response{Code: "INTEGRITY_MISMATCH", Bytes: len(data), SHA256: checksum}
	}
	p.received = append(p.received, receipt{sender, len(data), checksum})
	return response{OK: true, Code: "ACCEPTED", Bytes: len(data), SHA256: checksum}
}

type handler func(net.Conn, string, request) response

type endpoint struct {
	*nrp.Node
	listener  net.Listener
	port      int
	done      chan struct{}
	acceptErr error
	workers   sync.WaitGroup
	mu        sync.Mutex
	active    map[net.Conn]bool
	stopOnce  sync.Once
	closeErr  error
}

func start(node *nrp.Node, ln net.Listener, handle handler) *endpoint {
	e := &endpoint{Node: node, listener: ln, port: ln.Addr().(*net.TCPAddr).Port,
		done: make(chan struct{}), active: make(map[net.Conn]bool)}
	go e.serve(handle)
	return e
}

func (e *endpoint) serve(handle handler) {
	defer close(e.done)
	for {
		conn, err := e.listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				e.acceptErr = fmt.Errorf("%s: %w", e.Device, err)
			}
			return
		}
		e.mu.Lock()
		e.active[conn] = true
		e.mu.Unlock()
		e.workers.Go(func() {
			defer func() {
				conn.Close()
				e.mu.Lock()
				delete(e.active, conn)
				e.mu.Unlock()
			}()
			if conn.SetDeadline(time.Now().Add(5*time.Second)) != nil {
				return
			}
			stream := tls.Server(conn, e.Config)
			if stream.Handshake() != nil {
				return
			}
			defer stream.Close()
			state := stream.ConnectionState()
			if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 {
				return
			}
			cert := state.PeerCertificates[0]
			sender := cert.Subject.CommonName
			if (sender != "C1" && sender != "C2") || cert.VerifyHostname(sender) != nil {
				return
			}
			raw, err := nrp.Read(stream, nrp.MaxControl)
			var req request
			if err != nil || json.Unmarshal(raw, &req) != nil {
				return
			}
			_ = nrp.Send(stream, handle(stream, sender, req))
		})
	}
}

func (e *endpoint) stop() error {
	e.stopOnce.Do(func() {
		e.closeErr = e.listener.Close()
		<-e.done // No new workers can start after the accept loop exits.
		e.mu.Lock()
		for conn := range e.active {
			conn.Close()
		}
		e.mu.Unlock()
		e.workers.Wait()
	})
	return e.closeErr
}
