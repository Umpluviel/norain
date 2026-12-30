// Package network runs one mesh participant. Only the event loop mutates
// links, sessions and routing decisions. The packet path bypasses the loop.
package network

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/ice/v4"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
	"norain.local/norain/internal/network/tunnel"
)

var ErrUpdated = errors.New("signed membership updated, restart required")

type Options struct {
	ProgramVersion string
	CacheDir       string
	ControlRetry   func() (automatic, manual bool)
	TunName        string
	Listen         string
	PublicIP       string
	UDP            string
	System         bool
	STUN           []string
	Relay          string
	// Restrict all candidates to loopback for isolated integration tests.
	Loopback bool
	mux      ice.UDPMux
	Family   string
	Update   func(identity.Roster) error
}

type Node struct {
	cacheDirty   bool
	physical     atomic.Pointer[net.Interface]
	Tunnel       *tunnel.Tunnel
	ctx          context.Context
	cancel       context.CancelFunc
	me           identity.Member
	keys         identity.Keys
	roster       identity.Roster
	opt          Options
	events       chan func()
	done         chan struct{}
	failed       chan error
	closeOnce    sync.Once
	links        map[netip.Addr]*link
	grants       map[netip.Addr]grant
	control      map[netip.Addr]*controlPlan
	autoControl  bool
	nextControl  time.Time
	routeChanged atomic.Bool
	checkingIPs  bool
	lastIPs      map[netip.Addr]bool
	diagnostics  map[netip.Addr]string
	sessions     map[path]*session
	selected     map[netip.Addr]path
	retry        map[path]time.Time
	expiry       map[netip.Addr]time.Time
	services     []io.Closer
	offer        []byte
	selfHint     *endpointHint
}

// Only called after checking that address is a local unicast IP:port.
func (opt Options) listener(address string) (*net.ListenConfig, error) {
	ip := netip.MustParseAddrPort(address).Addr()
	if opt.Loopback && !ip.IsLoopback() {
		return nil, errors.New("回环测试模式不能监听非回环地址")
	}
	// Userspace nodes can outlive a capture started by a different profile.
	// Pin all real listeners, including the shared ICE mux, before binding.
	skip := ""
	if opt.System {
		skip = opt.TunName
	}
	return physical.Listener(ip, skip)
}

func (opt Options) listenUDP(address string) (net.PacketConn, error) {
	lc, err := opt.listener(address)
	if err != nil {
		return nil, err
	}
	return lc.ListenPacket(context.Background(), "udp", address)
}

// After a roster change an accepted socket can briefly outlive the old
// listener. Never enable address reuse or silently select another port.
func listenControl(ctx context.Context, lc *net.ListenConfig, address string) (net.Listener, error) {
	for attempt := 0; ; attempt++ {
		ln, err := lc.Listen(ctx, "tcp", address)
		busy := errors.Is(err, syscall.EADDRINUSE) || runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10048)) // WSAEADDRINUSE
		if !busy || attempt >= 8 {
			return ln, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(25<<min(attempt, 3)) * time.Millisecond):
		}
	}
}

func Start(ctx context.Context, k identity.Keys, r identity.Roster, opt Options) (*Node, error) {
	if e := k.Validate(); e != nil {
		return nil, e
	}
	if e := r.Verify(r.Owner()); e != nil {
		return nil, e
	}
	me, ok := r.Find(k.Device.ID())
	if !ok {
		return nil, errors.New("this device is not a member")
	}
	if opt.Family != "" && opt.Family != "4" && opt.Family != "6" {
		return nil, errors.New("family must be 4, 6 or empty")
	}
	if len(opt.STUN) > 4 {
		return nil, errors.New("at most four STUN addresses")
	}
	expiry := map[netip.Addr]time.Time{}
	control := map[netip.Addr]*controlPlan{}
	for _, m := range r.Members {
		cert, _ := x509.ParseCertificate(m.Cert)
		expiry[m.IP] = cert.NotAfter
		control[m.IP] = new(controlPlan)
	}
	if err := me.Device.CheckCurrent(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	n := &Node{
		ctx: ctx, cancel: cancel, me: me, keys: k, roster: r, opt: opt, expiry: expiry,
		events: make(chan func(), 512), done: make(chan struct{}), failed: make(chan error, 1),
		links: map[netip.Addr]*link{}, control: control,
		offer:       localOffer(opt.ProgramVersion),
		diagnostics: map[netip.Addr]string{}, sessions: map[path]*session{},
		retry: map[path]time.Time{}, selected: map[netip.Addr]path{},
	}
	success := false
	defer func() {
		if !success {
			cancel()
			n.cleanup()
		}
	}()
	var ln net.Listener
	if opt.Listen == "" {
		opt.Listen = me.Address
	}
	n.opt.Listen = opt.Listen
	if opt.PublicIP != "" {
		pub, err := netip.ParseAddr(opt.PublicIP)
		local, le := netip.ParseAddrPort(opt.Listen)
		if err != nil || le != nil || !n.allowed(pub) || pub.Is4() != local.Addr().Is4() || pub.Zone() != "" {
			return nil, errors.New("-public-ip requires a valid same-family IP and a local control listener")
		}
	}
	if opt.UDP != "" {
		bind, err := netip.ParseAddrPort(opt.UDP)
		if err != nil || bind.Port() == 0 || !n.allowed(bind.Addr()) || opt.mux != nil ||
			(opt.Family == "4" && bind.Addr().Is6()) || (opt.Family == "6" && bind.Addr().Is4()) {
			return nil, errors.New("invalid -udp IP:port or family mismatch")
		}
		if opt.PublicIP != "" && bind.Addr() != netip.MustParseAddrPort(opt.Listen).Addr() {
			return nil, errors.New("-udp and -listen must use the same local address with -public-ip")
		}
		pc, e := opt.listenUDP(opt.UDP)
		if e != nil {
			return nil, e
		}
		n.opt.mux = ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: pc})
		n.services = append(n.services, n.opt.mux)
	}
	if opt.Listen != "" {
		if !identity.ValidAddress(opt.Listen) {
			return nil, errors.New("invalid listen IP:port")
		}
		lc, e := opt.listener(opt.Listen)
		if e != nil {
			return nil, e
		}
		ln, e = listenControl(ctx, lc, opt.Listen)
		if e != nil {
			return nil, e
		}
		n.services = append(n.services, ln)
	}
	n.opt.STUN = slices.Clone(opt.STUN)
	for i, addr := range opt.STUN {
		if !identity.ValidAddress(addr) {
			return nil, errors.New("invalid STUN IP:port")
		}
		pc, e := opt.listenUDP(addr)
		if e != nil {
			return nil, e
		}
		n.services = append(n.services, pc)
		if opt.PublicIP != "" {
			ep := netip.MustParseAddrPort(addr)
			if ep.Addr() == netip.MustParseAddrPort(opt.Listen).Addr() {
				n.opt.STUN[i] = netip.AddrPortFrom(netip.MustParseAddr(opt.PublicIP), ep.Port()).String()
			}
		}
		go serveSTUN(pc)
	}
	if opt.Relay != "" {
		srv, grants, e := opt.startRelay(opt.Relay, r, me)
		if e != nil {
			return nil, e
		}
		n.grants = grants
		// Advertise the public control socket. The two relay allocations
		// still talk to one another on the relay host's local interface.
		if opt.PublicIP != "" {
			ep := netip.MustParseAddrPort(opt.Relay)
			if ep.Addr() == netip.MustParseAddrPort(opt.Listen).Addr() {
				for ip, g := range grants {
					g.Address = netip.AddrPortFrom(netip.MustParseAddr(opt.PublicIP), ep.Port()).String()
					grants[ip] = g
				}
			}
		}
		n.services = append(n.services, srv)
	}
	var e error
	n.Tunnel, e = tunnel.New(k, r, opt.System, opt.TunName)
	if e != nil {
		return nil, e
	}
	n.loadCache()
	success = true
	if ln != nil {
		go n.serve(ln)
	}
	go n.run()
	return n, nil
}

func (n *Node) post(f func()) bool {
	select {
	case <-n.ctx.Done():
		return false
	case n.events <- f:
		return true
	}
}

func (n *Node) fail(e error) {
	select {
	case n.failed <- e:
	default:
	}
	n.cancel()
}

func (n *Node) Errors() <-chan error { return n.failed }

func (n *Node) Close() { n.closeOnce.Do(n.cancel); <-n.done }

func (n *Node) cleanup() {
	for _, l := range n.links {
		l.ws.SetDeadline(time.Now())
	}
	for _, s := range n.sessions {
		s.agent.Close()
	}
	if n.Tunnel != nil {
		n.Tunnel.Close()
	}
	for _, s := range n.services {
		s.Close()
	}
}

func (n *Node) run() {
	defer close(n.done)
	defer n.cleanup()
	defer n.flushCache()
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	previous := time.Now()
	for ticks := 0; ; {
		select {
		case <-n.ctx.Done():
			return
		case f := <-n.events:
			f()
		case <-t.C:
			now := time.Now()
			// Use wall time as some platforms pause their monotonic clock in sleep.
			wake := n.routeChanged.Swap(false) || now.UnixMilli()-previous.UnixMilli() > 3000
			previous = now
			if ticks%5 == 0 || wake || (!n.nextControl.IsZero() && !now.Before(n.nextControl)) {
				n.maintain(now, wake)
			}
			if ticks%5 == 0 {
				n.flushCache()
				n.checkLocalAddresses()
				n.announce()
			}
			n.reconcile(now)
			ticks++
		}
	}
}

func (n *Node) maintain(now time.Time, wake bool) {
	automatic, manual := true, false
	if n.opt.ControlRetry != nil {
		automatic, manual = n.opt.ControlRetry()
	}
	n.autoControl = automatic
	n.nextControl = time.Time{}
	if now.After(n.expiry[n.me.IP]) {
		n.fail(errors.New("device expired"))
		return
	}
	for _, m := range n.roster.Members {
		if m.IP == n.me.IP {
			continue
		}
		if now.After(n.expiry[m.IP]) {
			if l := n.links[m.IP]; l != nil {
				l.ws.SetDeadline(now)
			}
			n.diagnostics[m.IP] = "certificate expired"
			continue
		}
		if n.links[m.IP] != nil {
			continue
		}
		plan := n.control[m.IP]
		target, changed := n.controlTarget(m, now, automatic, manual)
		if target == "" {
			continue
		}
		if plan.start(now, automatic, manual, wake || changed) {
			plan.lastTarget = target
			go func() {
				err := n.dial(m, target)
				n.post(func() {
					plan.dialing = false
					if err != nil && n.links[m.IP] == nil {
						plan.failed(time.Now(), err, n.opt.ControlRetry != nil)
						n.scheduleControl(plan)
					}
				})
			}()
		} else {
			n.scheduleControl(plan)
		}
	}
}

func (n *Node) via(ip netip.Addr) *link {
	if p := n.control[ip]; p != nil && p.incompatible {
		return nil
	}
	if l := n.links[ip]; n.readyLink(l) {
		return l
	}
	var best *link
	for _, l := range n.links {
		if n.readyLink(l) && slices.Contains(l.hello.Peers, ip) && (best == nil || l.peer.Less(best.peer)) {
			best = l
		}
	}
	return best
}

func (n *Node) reconcile(now time.Time) {
	for p, s := range n.sessions {
		if now.After(n.expiry[p.peer]) || (!s.up && !s.deadline.After(now)) {
			n.drop(p, s)
		}
	}
	for _, m := range n.roster.Members {
		if m.IP == n.me.IP || now.After(n.expiry[m.IP]) {
			continue
		}
		if n.me.IP.Less(m.IP) && n.via(m.IP) != nil {
			paths := []path{{peer: m.IP}}
			for ip, l := range n.links {
				if ip != m.IP && l.hello.TURN.Address != "" && slices.Contains(l.hello.Peers, m.IP) {
					paths = append(paths, path{m.IP, ip})
				}
			}
			for _, p := range paths {
				if n.sessions[p] == nil && !now.Before(n.retry[p]) {
					if e := n.begin(p, nil); e != nil {
						n.diagnostics[m.IP] = e.Error()
						n.retry[p] = now.Add(2 * time.Second)
					}
				}
			}
		}
		n.choose(m.IP, now)
	}
}

// Keep direct paths preferred. Rank competing member relays by measured
// ICE RTT, keeping the current relay when the difference is just jitter.
func pathCost(s *session) time.Duration {
	if !s.path.relay.IsValid() {
		return 0
	}
	stats, ok := s.agent.GetSelectedCandidatePairStats()
	if !ok || stats.CurrentRoundTripTime <= 0 {
		return time.Hour
	}
	return max(time.Microsecond, time.Duration(stats.CurrentRoundTripTime*float64(time.Second)))
}

func (n *Node) choose(ip netip.Addr, now time.Time) {
	old, ok := n.selected[ip]
	var best *session
	var cost, oldCost time.Duration
	for p, s := range n.sessions {
		if p.peer != ip || !s.up {
			continue
		}
		c := pathCost(s)
		if ok && p == old {
			oldCost = c
		}
		if best == nil || c < cost || c == cost && p.relay.Less(best.path.relay) {
			best, cost = s, c
		}
	}
	if best == nil {
		if ok {
			delete(n.selected, ip)
			n.Tunnel.Bind.Route(ip, nil, false)
		}
		return
	}
	if ok && old == best.path {
		return
	}
	if ok && n.sessions[old] != nil && n.sessions[old].up {
		if now.Sub(best.since) < time.Second || cost > 0 && oldCost <= cost+max(cost/10, 5*time.Millisecond) {
			return
		}
	}
	n.Tunnel.Bind.Route(ip, best.conn, best.path.relay.IsValid())
	n.selected[ip] = best.path
}

type Status struct {
	DirectBytes, RelayBytes uint64
	Reason                  string
	Underlay                []netip.Addr
	Name                    string
	IP                      netip.Addr
	Control                 bool
	ProgramVersion          string   `json:",omitempty"`
	ProtocolVersion         int      `json:",omitempty"`
	Capabilities            []string `json:",omitempty"`
	Negotiation             string   `json:",omitempty"`
	ControlSource           string   `json:",omitempty"`
	ControlState            string
	ControlError            string    `json:",omitempty"`
	NextControlRetry        time.Time `json:",omitzero"`
	Path                    string
	Candidates              []string
	STUN                    []string
	ControlAddress          netip.Addr
	TURN                    string
	LastICE                 time.Time
	Diagnostic              string
}

func (n *Node) Status() []Status {
	out := make(chan []Status, 1)
	n.post(func() {
		var rows []Status
		now := time.Now()
		for _, m := range n.roster.Members {
			if m.IP == n.me.IP {
				continue
			}
			row := Status{Name: m.Name, IP: m.IP, Control: n.links[m.IP] != nil, Path: "unreachable", Diagnostic: n.diagnostics[m.IP]}
			plan := n.control[m.IP]
			plan.describe(&row, n.autoControl, plan.cachedTarget(m.Address, now) != "" || n.confirmedHint(m.IP, now), now.After(n.expiry[m.IP]))
			if plan.incompatible {
				row.Negotiation = "incompatible"
			}
			row.DirectBytes, row.RelayBytes = n.Tunnel.Bind.Traffic(m.IP)
			row.Reason = "等待 ICE 双向连通检查"
			if n.via(m.IP) == nil {
				row.Reason = "等待引导节点，暂无可达的控制入口或共同在线成员"
			}
			if l := n.links[m.IP]; l != nil {
				row.Negotiation = l.agreed.state
				row.ProgramVersion = l.agreed.program
				row.ProtocolVersion = l.agreed.version
				row.Capabilities = slices.Clone(l.agreed.features)
				row.ControlSource = l.source
				row.STUN = l.stunAddresses(false)
				row.ControlAddress = l.remote
				row.TURN = l.hello.TURN.Address
			}
			for p, s := range n.sessions {
				if p.peer != m.IP || !s.up {
					continue
				}
				pair, e := s.agent.GetSelectedCandidatePair()
				if e != nil || pair == nil {
					continue
				}
				kind := "direct"
				if p.relay.IsValid() {
					kind = "TURN@" + p.relay.String()
					// The peer allocation can have a private address on the
					// relay server. Only the server itself is on our wire.
					if l := n.links[p.relay]; l != nil {
						if ep, err := netip.ParseAddrPort(l.hello.TURN.Address); err == nil {
							row.Underlay = append(row.Underlay, ep.Addr())
						}
					}
				} else if ip, e := netip.ParseAddr(pair.Remote.Address()); e == nil {
					row.Underlay = append(row.Underlay, ip)
				}
				label := fmt.Sprintf("%s/%s/%s-%s", kind, pair.Local.NetworkType(), pair.Local.Type(), pair.Remote.Type())
				row.Candidates = append(row.Candidates, label)
				if p == n.selected[m.IP] {
					row.Path = label
					row.Reason = "直连可用，优先传输"
					if p.relay.IsValid() {
						row.Reason = "直连尚未稳定，优先使用低延迟中继"
					}
					stats, _ := s.agent.GetSelectedCandidatePairStats()
					row.LastICE = stats.LastPacketReceivedTimestamp
				}
			}
			slices.Sort(row.Candidates)
			rows = append(rows, row)
		}
		out <- rows
	})
	select {
	case <-n.ctx.Done():
		return nil
	case rows := <-out:
		return rows
	}
}
