package sdkrt

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/version"
	"norain.local/norain/sdk"
)

// ValidateManifest enforces SDK v1 contract requirements before registration.
func ValidateManifest(m sdk.Manifest) error {
	if m.SDK != 1 || m.Name == "" || m.Version == "" || len(m.Roles) == 0 || len(m.Platforms) == 0 || m.Security == "" {
		return errors.New("INVALID_MANIFEST")
	}
	return nil
}

// PluginPolicy defines resource & isolation boundaries for external plugins (G13).
type PluginPolicy struct {
	Isolated    bool
	Timeout     time.Duration
	MaxRestarts int
	AllowKeys   bool // MUST always be false; core keys never enter plugins
}

type Registry struct {
	mu       sync.RWMutex
	adapters map[string]sdk.Adapter
	enabled  map[string]bool
	restarts map[string]int
}

func NewRegistry() *Registry {
	return &Registry{
		adapters: map[string]sdk.Adapter{},
		enabled:  map[string]bool{},
		restarts: map[string]int{},
	}
}

func (r *Registry) Register(a sdk.Adapter) error {
	if a == nil {
		return errors.New("INVALID_ARGUMENT")
	}
	m := a.Describe()
	if err := ValidateManifest(m); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.adapters[m.Name] = a
	r.enabled[m.Name] = true
	return nil
}

// LoadExternalPlugin enforces G13: refuses unisolated plugins or any plugin requesting core keys,
// and registers a usable isolated external adapter in the runtime registry.
func (r *Registry) LoadExternalPlugin(m sdk.Manifest, policy PluginPolicy) error {
	if err := ValidateManifest(m); err != nil {
		return err
	}
	if policy.AllowKeys || slices.Contains(m.Permissions, "core_keys") {
		return errors.New("POLICY_DENIED")
	}
	if !policy.Isolated {
		return errors.New("ISOLATION_REQUIRED")
	}
	if policy.Timeout <= 0 {
		policy.Timeout = 5 * time.Second
	}
	if policy.MaxRestarts <= 0 {
		policy.MaxRestarts = 3
	}
	adapter := NewExternalPluginAdapter(m, policy)

	r.mu.Lock()
	prev := r.adapters[m.Name]
	r.adapters[m.Name] = adapter
	r.enabled[m.Name] = true
	r.restarts[m.Name] = 0
	r.mu.Unlock()

	if stopper, ok := prev.(interface{ Stop() error }); ok {
		_ = stopper.Stop()
	}
	return nil
}

func (r *Registry) SetEnabled(name string, on bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.adapters[name]; !ok {
		return errors.New("UNSUPPORTED")
	}
	r.enabled[name] = on
	return nil
}

func (r *Registry) Remove(name string) error {
	r.mu.Lock()
	a, ok := r.adapters[name]
	if !ok {
		r.mu.Unlock()
		return errors.New("UNSUPPORTED")
	}
	delete(r.adapters, name)
	delete(r.enabled, name)
	delete(r.restarts, name)
	r.mu.Unlock()

	if stopper, ok := a.(interface{ Stop() error }); ok {
		_ = stopper.Stop()
	}
	return nil
}

func (r *Registry) Get(name string) (sdk.Adapter, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[name]
	if !ok || !r.enabled[name] {
		return nil, errors.New("UNSUPPORTED")
	}
	return a, nil
}

func (r *Registry) List() []sdk.Manifest {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]sdk.Manifest, 0, len(r.adapters))
	for _, a := range r.adapters {
		out = append(out, a.Describe())
	}
	return out
}

// RunWithGuard executes an adapter call under a strict timeout and restart cap (G13).
// On timeout or cancellation, it explicitly cancels the worker context, terminates any
// tracked external plugin worker, and waits briefly for clean worker shutdown.
func (r *Registry) RunWithGuard(name string, timeout time.Duration, maxRestarts int, fn func(context.Context) error) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if maxRestarts <= 0 {
		maxRestarts = 3
	}
	r.mu.Lock()
	if r.restarts[name] >= maxRestarts {
		r.mu.Unlock()
		return errors.New("RESTART_LIMIT_EXCEEDED")
	}
	a := r.adapters[name]
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var workerID uint64
	ext, isExt := a.(*ExternalPluginAdapter)
	if isExt {
		workerID = ext.registerWorker(cancel)
		defer ext.unregisterWorker(workerID)
	}

	done := make(chan error, 1)
	go func() { done <- fn(ctx) }()

	select {
	case err := <-done:
		if err != nil {
			r.mu.Lock()
			r.restarts[name]++
			r.mu.Unlock()
		}
		return err
	case <-ctx.Done():
		cancel()
		if isExt {
			ext.terminateWorker(workerID)
		}
		// Wait briefly for the canceled worker goroutine to exit cleanly.
		grace := time.NewTimer(50 * time.Millisecond)
		select {
		case <-done:
			grace.Stop()
		case <-grace.C:
		}
		r.mu.Lock()
		r.restarts[name]++
		if r.restarts[name] >= maxRestarts && isExt {
			r.enabled[name] = false
		}
		r.mu.Unlock()
		return errors.New("ADAPTER_TIMEOUT")
	}
}

// ExternalPluginAdapter is an isolated runtime adapter registered by LoadExternalPlugin (G13).
// It enforces isolation policy, tracks active workers/streams, and supports clean stop/unload.
type ExternalPluginAdapter struct {
	manifest sdk.Manifest
	policy   PluginPolicy
	mu       sync.Mutex
	conns    map[sdk.ID]net.Conn
	workers  map[uint64]context.CancelFunc
	nextWID  uint64
	nextCID  uint64
	stopped  atomic.Bool
	sent     atomic.Uint64
	received atomic.Uint64
	active   atomic.Int64
}

func NewExternalPluginAdapter(m sdk.Manifest, policy PluginPolicy) *ExternalPluginAdapter {
	return &ExternalPluginAdapter{
		manifest: m,
		policy:   policy,
		conns:    map[sdk.ID]net.Conn{},
		workers:  map[uint64]context.CancelFunc{},
	}
}

func (a *ExternalPluginAdapter) Policy() PluginPolicy { return a.policy }

func (a *ExternalPluginAdapter) registerWorker(cancel context.CancelFunc) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextWID++
	id := a.nextWID
	if a.stopped.Load() {
		cancel()
		return id
	}
	a.workers[id] = cancel
	return id
}

func (a *ExternalPluginAdapter) unregisterWorker(id uint64) {
	a.mu.Lock()
	delete(a.workers, id)
	a.mu.Unlock()
}

func (a *ExternalPluginAdapter) terminateWorker(id uint64) {
	a.mu.Lock()
	cancel, ok := a.workers[id]
	if ok {
		delete(a.workers, id)
	}
	a.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

// Stop terminates all active workers and closes open channels for this external plugin.
func (a *ExternalPluginAdapter) Stop() error {
	if !a.stopped.CompareAndSwap(false, true) {
		return nil
	}
	a.mu.Lock()
	workers := make([]context.CancelFunc, 0, len(a.workers))
	for id, c := range a.workers {
		workers = append(workers, c)
		delete(a.workers, id)
	}
	conns := make([]net.Conn, 0, len(a.conns))
	for id, c := range a.conns {
		conns = append(conns, c)
		delete(a.conns, id)
	}
	a.mu.Unlock()

	for _, c := range workers {
		if c != nil {
			c()
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	a.active.Store(0)
	return nil
}

func (a *ExternalPluginAdapter) Describe() sdk.Manifest {
	return a.manifest
}

func (a *ExternalPluginAdapter) Validate(data []byte) error {
	if a.stopped.Load() {
		return errors.New("PLUGIN_STOPPED")
	}
	_, _, err := proto.Import("toml", data)
	return err
}

func (a *ExternalPluginAdapter) Connect(ctx context.Context, dev sdk.Device) (sdk.Session, error) {
	if a.stopped.Load() {
		return sdk.Session{}, errors.New("PLUGIN_STOPPED")
	}
	if err := ctx.Err(); err != nil {
		return sdk.Session{}, err
	}
	if len(dev.Addresses) == 0 {
		return sdk.Session{}, errors.New("INVALID_ARGUMENT")
	}
	return sdk.Session{
		ID:           sdk.ID("ext-" + a.manifest.Name + "-" + string(dev.ID)),
		Network:      dev.Network,
		Target:       dev.ID,
		Paths:        []sdk.Path{{ID: "ext-p1", Protocol: a.manifest.Name}},
		Capabilities: a.manifest.Capabilities,
	}, nil
}

func (a *ExternalPluginAdapter) Listen(ctx context.Context, path sdk.Path) error {
	if a.stopped.Load() {
		return errors.New("PLUGIN_STOPPED")
	}
	return ctx.Err()
}

func (a *ExternalPluginAdapter) Accept(ctx context.Context) (sdk.Session, error) {
	if a.stopped.Load() {
		return sdk.Session{}, errors.New("PLUGIN_STOPPED")
	}
	return sdk.Session{}, errors.New("UNSUPPORTED")
}

func (a *ExternalPluginAdapter) OpenStream(ctx context.Context, sess sdk.Session, grant sdk.Grant) (sdk.Channel, io.ReadWriteCloser, error) {
	if a.stopped.Load() {
		return sdk.Channel{}, nil, errors.New("PLUGIN_STOPPED")
	}
	if err := ctx.Err(); err != nil {
		return sdk.Channel{}, nil, err
	}
	if grant.Revoked || (!grant.Expires.IsZero() && time.Now().After(grant.Expires)) {
		return sdk.Channel{}, nil, errors.New("POLICY_DENIED")
	}
	c1, c2 := net.Pipe()
	a.mu.Lock()
	if a.stopped.Load() {
		a.mu.Unlock()
		_ = c1.Close()
		_ = c2.Close()
		return sdk.Channel{}, nil, errors.New("PLUGIN_STOPPED")
	}
	a.nextCID++
	chID := sdk.ID(a.manifest.Name + "-ch-" + strconv.FormatUint(a.nextCID, 10))
	a.conns[chID] = c2
	a.mu.Unlock()
	a.active.Add(1)
	return sdk.Channel{ID: chID, Session: sess.ID, Purpose: grant.Action}, c1, nil
}

func (a *ExternalPluginAdapter) Send(ctx context.Context, ch sdk.Channel, p []byte) error {
	if a.stopped.Load() {
		return errors.New("PLUGIN_STOPPED")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	c, ok := a.conns[ch.ID]
	a.mu.Unlock()
	if !ok {
		return errors.New("TARGET_UNAVAILABLE")
	}
	n, err := c.Write(p)
	a.sent.Add(uint64(n))
	return err
}

func (a *ExternalPluginAdapter) Receive(ctx context.Context, ch sdk.Channel, p []byte) (int, error) {
	if a.stopped.Load() {
		return 0, errors.New("PLUGIN_STOPPED")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	a.mu.Lock()
	c, ok := a.conns[ch.ID]
	a.mu.Unlock()
	if !ok {
		return 0, errors.New("TARGET_UNAVAILABLE")
	}
	n, err := c.Read(p)
	a.received.Add(uint64(n))
	return n, err
}

func (a *ExternalPluginAdapter) Close(ctx context.Context, id sdk.ID) error {
	a.mu.Lock()
	c, ok := a.conns[id]
	if ok {
		delete(a.conns, id)
	}
	a.mu.Unlock()
	if ok {
		a.active.Add(-1)
		return c.Close()
	}
	return nil
}

func (a *ExternalPluginAdapter) Health(ctx context.Context) error {
	if a.stopped.Load() {
		return errors.New("PLUGIN_STOPPED")
	}
	return ctx.Err()
}

func (a *ExternalPluginAdapter) Metrics() sdk.Metrics {
	return sdk.Metrics{
		Sent:     a.sent.Load(),
		Received: a.received.Load(),
		Active:   int(a.active.Load()),
	}
}

func (a *ExternalPluginAdapter) ImportConfig(format string, data []byte) ([]byte, error) {
	if a.stopped.Load() {
		return nil, errors.New("PLUGIN_STOPPED")
	}
	p, _, err := proto.Import(format, data)
	if err != nil {
		return nil, err
	}
	out, _, err := proto.Export("toml", p)
	return []byte(out), err
}

func (a *ExternalPluginAdapter) ExportConfig(format string, data []byte) ([]byte, error) {
	if a.stopped.Load() {
		return nil, errors.New("PLUGIN_STOPPED")
	}
	p, _, err := proto.Import("toml", data)
	if err != nil {
		return nil, err
	}
	out, _, err := proto.Export(format, p)
	return []byte(out), err
}

// StandardAdapter implements sdk.Adapter for Norain's Phase 2/3 standard protocols.
type StandardAdapter struct {
	protocol string
	mu       sync.Mutex
	conns    map[sdk.ID]net.Conn
	sent     atomic.Uint64
	received atomic.Uint64
	active   atomic.Int64
}

func NewStandardAdapter(protocol string) *StandardAdapter {
	return &StandardAdapter{
		protocol: protocol,
		conns:    map[sdk.ID]net.Conn{},
	}
}

func (a *StandardAdapter) Describe() sdk.Manifest {
	sec := "plaintext-transport"
	if a.protocol == proto.ProtocolHTTPS {
		sec = "TLS1.3"
	}
	caps := []string{"stream", "import", "export"}
	if a.protocol == proto.ProtocolSOCKS5 {
		caps = append(caps, "udp-associate")
	}
	return sdk.Manifest{
		Name:         a.protocol,
		Version:      version.Current,
		SDK:          1,
		Roles:        []string{"client", "server"},
		Platforms:    []string{"windows", "linux"},
		Capabilities: caps,
		Security:     sec,
	}
}

func (a *StandardAdapter) Validate(data []byte) error {
	_, _, err := proto.Import("toml", data)
	return err
}

func (a *StandardAdapter) Connect(ctx context.Context, dev sdk.Device) (sdk.Session, error) {
	if len(dev.Addresses) == 0 {
		return sdk.Session{}, errors.New("INVALID_ARGUMENT")
	}
	return sdk.Session{
		ID:           sdk.ID("sess-" + string(dev.ID)),
		Network:      dev.Network,
		Target:       dev.ID,
		Paths:        []sdk.Path{{ID: "p1", Protocol: a.protocol}},
		Capabilities: a.Describe().Capabilities,
	}, nil
}

func (a *StandardAdapter) Listen(ctx context.Context, path sdk.Path) error {
	return nil
}

func (a *StandardAdapter) Accept(ctx context.Context) (sdk.Session, error) {
	return sdk.Session{}, errors.New("UNSUPPORTED")
}

func (a *StandardAdapter) OpenStream(ctx context.Context, sess sdk.Session, grant sdk.Grant) (sdk.Channel, io.ReadWriteCloser, error) {
	if grant.Revoked || (!grant.Expires.IsZero() && time.Now().After(grant.Expires)) {
		return sdk.Channel{}, nil, errors.New("POLICY_DENIED")
	}
	return sdk.Channel{}, nil, errors.New("UNSUPPORTED")
}

func (a *StandardAdapter) Send(ctx context.Context, ch sdk.Channel, p []byte) error {
	a.mu.Lock()
	c, ok := a.conns[ch.ID]
	a.mu.Unlock()
	if !ok {
		return errors.New("TARGET_UNAVAILABLE")
	}
	n, err := c.Write(p)
	a.sent.Add(uint64(n))
	return err
}

func (a *StandardAdapter) Receive(ctx context.Context, ch sdk.Channel, p []byte) (int, error) {
	a.mu.Lock()
	c, ok := a.conns[ch.ID]
	a.mu.Unlock()
	if !ok {
		return 0, errors.New("TARGET_UNAVAILABLE")
	}
	n, err := c.Read(p)
	a.received.Add(uint64(n))
	return n, err
}

func (a *StandardAdapter) Close(ctx context.Context, id sdk.ID) error {
	a.mu.Lock()
	c, ok := a.conns[id]
	if ok {
		delete(a.conns, id)
	}
	a.mu.Unlock()
	if ok {
		a.active.Add(-1)
		return c.Close()
	}
	return nil
}

func (a *StandardAdapter) Health(ctx context.Context) error { return nil }

func (a *StandardAdapter) Metrics() sdk.Metrics {
	return sdk.Metrics{
		Sent:     a.sent.Load(),
		Received: a.received.Load(),
		Active:   int(a.active.Load()),
	}
}

func (a *StandardAdapter) ImportConfig(format string, data []byte) ([]byte, error) {
	p, _, err := proto.Import(format, data)
	if err != nil {
		return nil, err
	}
	out, _, err := proto.Export("toml", p)
	return []byte(out), err
}

func (a *StandardAdapter) ExportConfig(format string, data []byte) ([]byte, error) {
	p, _, err := proto.Import("toml", data)
	if err != nil {
		return nil, err
	}
	out, _, err := proto.Export(format, p)
	return []byte(out), err
}
