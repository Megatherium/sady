package canary

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
)

type Options struct {
	Paths                                    []string
	Mode, PermissionAction, FailurePolicy    string
	ResponseDeadline, RotateEvery, RetainFor time.Duration
}

func (o Options) defaults() Options {
	if o.Mode == "" {
		o.Mode = "notify"
	}
	if o.PermissionAction == "" {
		o.PermissionAction = "allow"
	}
	if o.FailurePolicy == "" {
		o.FailurePolicy = "allow"
	}
	if o.ResponseDeadline == 0 {
		o.ResponseDeadline = 50 * time.Millisecond
	}
	if o.RotateEvery == 0 {
		o.RotateEvery = 24 * time.Hour
	}
	if o.RetainFor == 0 {
		o.RetainFor = time.Hour
	}
	return o
}
func (o Options) Validate() error {
	o = o.defaults()
	if o.Mode != "notify" && o.Mode != "permission" || o.PermissionAction != "allow" && o.PermissionAction != "deny" || o.FailurePolicy != "allow" && o.FailurePolicy != "deny" {
		return errors.New("invalid canary mode/action/failure policy")
	}
	if o.ResponseDeadline < time.Millisecond || o.ResponseDeadline > 100*time.Millisecond {
		return errors.New("canary response deadline must be 1..100ms")
	}
	if o.RotateEvery < time.Minute || o.RetainFor < time.Second || o.RetainFor >= o.RotateEvery {
		return errors.New("canary rotation must be >=1m and retention must be >=1s and shorter than rotation")
	}
	if len(o.Paths) == 0 || len(o.Paths) > MaxDirectories {
		return errors.New("canary requires 1..16 host directories")
	}
	return nil
}

type event struct {
	object                  Object
	fd, pidfd, pid          int
	permission, invalidated bool
	mask                    uint64
	dequeued                time.Time
	result, responseReason  string
}
type transport interface {
	Watch([]*file) error
	Read(context.Context) ([]event, error)
	Respond(context.Context, event, string) error
	Close() error
	Mechanism() string
}
type View struct {
	Ready      bool      `json:"ready"`
	Reason     string    `json:"reason,omitempty"`
	At         time.Time `json:"at,omitempty"`
	ValidUntil time.Time `json:"valid_until,omitempty"`
}
type view struct {
	View
	init hostproc.Identity
}
type Proof struct {
	Object
	At, ValidUntil time.Time
}
type Adapter struct {
	options      Options
	gate         chan struct{}
	mu           sync.RWMutex
	index        atomic.Pointer[objectIndex]
	run          *session
	views        map[string][]view
	latest       map[string]View
	watchObjects func(context.Context, []Object) error
	open         func(Options) (transport, error)
	hostView     func() error
	owner        uint32
	clock        func() time.Time
	measureView  func(context.Context, *registry, hostproc.Identity) error
}

// Published under mu after watch installation; objects never references mutable
// registry files. Consumer reads perform no lifecycle wait or filesystem I/O.
type objectIndex struct {
	session *session
	objects map[Object]time.Time
}

const LookupTimeout = 5 * time.Millisecond

type session struct {
	registry     *registry
	transport    transport
	emit         source.Emit
	cancel       context.CancelFunc
	done         chan error
	joined       chan struct{}
	mu           sync.Mutex
	loss         uint64
	reason       string
	witness      Object
	witnessReady chan struct{}
	witnessOpen  <-chan error
	rotated      time.Time
	self         hostproc.Identity
	invalid      atomic.Bool
	invalidate   func()
}

func New(options Options, watch func(context.Context, []Object) error) *Adapter {
	return &Adapter{options: options.defaults(), gate: make(chan struct{}, 1), views: map[string][]view{}, latest: map[string]View{}, watchObjects: watch, open: openNative, clock: time.Now, hostView: hostView, measureView: func(ctx context.Context, r *registry, init hostproc.Identity) error { return r.view(ctx, init) }}
}
func (a *Adapter) installSession(s *session) {
	s.invalidate = func() { a.clearProofs(s) }
	a.mu.Lock()
	defer a.mu.Unlock()
	a.run = s
	a.views = map[string][]view{}
	a.latest = map[string]View{}
	a.index.Store(nil)
}
func (a *Adapter) clearProofs(s *session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run == s {
		a.views = map[string][]view{}
		a.latest = map[string]View{}
		a.index.Store(nil)
	}
}
func (a *Adapter) publishObjects(s *session) {
	index := &objectIndex{session: s, objects: make(map[Object]time.Time, len(s.registry.files))}
	for _, f := range s.registry.files {
		index.objects[f.Object] = f.expires
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run == s && !s.invalid.Load() {
		a.index.Store(index)
	}
}
func (*Adapter) Name() string { return "canary" }
func (a *Adapter) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case a.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (a *Adapter) Probe(ctx context.Context) (source.Probe, error) {
	p := source.Probe{Capabilities: []source.Capability{{Objective: source.Canary, Mode: source.Event, NeedsAttribution: true}}}
	if err := a.options.Validate(); err != nil {
		p.Reason = err.Error()
		return p, nil
	}
	if err := ctx.Err(); err != nil {
		return p, err
	}
	if uint32(os.Geteuid()) != a.owner {
		p.Reason = "canary creation requires the host root user"
		return p, nil
	}
	if err := a.hostView(); err != nil {
		p.Reason = err.Error()
		return p, nil
	}
	// Creation and live attachment, rather than the configuration, admit the feed.
	t, err := a.open(a.options)
	if err != nil {
		p.Reason = err.Error()
		return p, nil
	}
	p.Reason = t.Mechanism()
	if p.Reason == "inotify (unattributed)" {
		p.Capabilities = nil
	}
	t.Close()
	p.Available = true
	p.Scope.Host = true
	return p, nil
}
func hostView() error {
	for _, ns := range []string{"pid", "mnt"} {
		own, e1 := os.Readlink("/proc/self/ns/" + ns)
		host, e2 := os.Readlink("/proc/1/ns/" + ns)
		if e1 != nil || e2 != nil || own != host {
			return errors.New("canaries require host PID/mount namespaces")
		}
	}
	return nil
}
func objects(files []*file) []Object {
	result := make([]Object, 0, len(files))
	for _, f := range files {
		result = append(result, f.Object)
	}
	return result
}
func (a *Adapter) Start(ctx context.Context, emit source.Emit) (source.Activation, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Activation{}, err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	running := a.run != nil
	a.mu.Unlock()
	if running {
		return source.Activation{}, errors.New("canary session already running")
	}
	p, err := a.Probe(ctx)
	if err != nil {
		return source.Activation{}, err
	}
	if !p.Available {
		return source.Activation{}, errors.New(p.Reason)
	}
	r, err := newRegistry(a.options.Paths, a.owner)
	if err != nil {
		return source.Activation{}, err
	}
	r.files, err = r.create(ctx)
	if err != nil {
		r.close()
		return source.Activation{}, err
	}
	t, err := a.open(a.options)
	if err != nil {
		r.close()
		return source.Activation{}, err
	}
	worker, cancel := context.WithCancel(context.Background())
	s := &session{registry: r, transport: t, emit: emit, cancel: cancel, done: make(chan error, 1), joined: make(chan struct{}), rotated: a.clock()}
	s.self, _ = (hostproc.Reader{}).Identity(os.Getpid())
	a.installSession(s)
	if err := t.Watch(r.files); err != nil {
		cancel()
		close(s.joined)
		s.done <- err
		return source.Activation{}, err
	}
	if a.watchObjects != nil {
		if err := a.watchObjects(ctx, objects(r.files)); err != nil {
			cancel()
			close(s.joined)
			s.done <- err
			return source.Activation{}, err
		}
	}
	a.publishObjects(s)
	go a.read(worker, s)
	if err := a.verify(ctx, s); err != nil {
		s.invalid.Store(true)
		a.clearProofs(s)
		return source.Activation{}, err
	}
	return source.Activation{Evidence: "fresh private-object witness; " + t.Mechanism() + "; host-only proof required per target; permission_action=" + a.options.PermissionAction, Done: s.done}, nil
}
func (a *Adapter) verify(ctx context.Context, s *session) error {
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	ready := make(chan struct{})
	s.mu.Lock()
	s.witness = s.registry.files[0].Object
	s.witnessReady = ready
	s.mu.Unlock()
	f := s.registry.files[0]
	opened := make(chan error, 1)
	witnessFile, err := duplicateWitness(f)
	if err != nil {
		return err
	}
	s.witnessOpen = opened
	// A permission event can block open. The reader responds independently;
	// closing a failed group releases its pending permission requests.
	go func() {
		defer closeEventFD(witnessFile.dir)
		fd, err := openWitness(witnessFile)
		if err == nil {
			closeEventFD(fd)
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		s.witnessOpen = nil
		if err != nil {
			return err
		}
	case <-ctx.Done():
		s.transport.Close()
		return fmt.Errorf("canary witness open deadline: %w", ctx.Err())
	}
	select {
	case <-ready:
		return nil
	case <-s.joined:
		return errors.New("canary watcher exited")
	case <-ctx.Done():
		return fmt.Errorf("canary witness not received: %w", ctx.Err())
	}
}
func (s *session) gap(reason string) {
	s.invalid.Store(true)
	s.mu.Lock()
	if s.loss < ^uint64(0) {
		s.loss++
	}
	s.reason = reason
	count := s.loss
	s.mu.Unlock()
	if s.invalidate != nil {
		s.invalidate()
	}
	s.emit(source.Observation{Kind: "source.loss", Result: "observed", SensorLoss: count, LossReason: reason})
}
func (a *Adapter) read(ctx context.Context, s *session) {
	var terminal error
	defer func() { s.transport.Close(); s.done <- terminal; close(s.joined) }()
	for {
		events, err := s.transport.Read(ctx)
		if err != nil {
			if ctx.Err() == nil {
				terminal = err
				s.gap("canary watcher failed or overflowed; reprobe required: " + err.Error())
			}
			return
		}
		a.batch(ctx, s, events)
	}
}
func (a *Adapter) batch(ctx context.Context, s *session, events []event) {
	// Answer the entire permission batch before object/proc reads. All events
	// share the original dequeue deadline; overdue events use the failure policy.
	for i := range events {
		if events[i].permission {
			events[i] = a.respond(ctx, s, events[i])
		}
	}
	for _, e := range events {
		a.accept(ctx, s, e)
	}
}
func (a *Adapter) respond(ctx context.Context, s *session, e event) event {
	decision := a.options.PermissionAction
	deadline := e.dequeued.Add(a.options.ResponseDeadline)
	if e.dequeued.IsZero() {
		deadline = time.Now().Add(a.options.ResponseDeadline)
	}
	if !time.Now().Before(deadline) {
		decision = a.options.FailurePolicy
		e.responseReason = "canary dequeued permission deadline exceeded"
		deadline = time.Now().Add(a.options.ResponseDeadline)
	}
	if e.pid == s.self.PID {
		decision = "allow"
	}
	reply, cancel := context.WithDeadline(ctx, deadline)
	err := s.transport.Respond(reply, e, decision)
	cancel()
	if err != nil {
		fallback, cancel := context.WithTimeout(context.Background(), a.options.ResponseDeadline)
		policy := a.options.FailurePolicy
		if e.pid == s.self.PID {
			policy = "allow"
		}
		fallbackErr := s.transport.Respond(fallback, e, policy)
		cancel()
		if fallbackErr != nil {
			s.transport.Close()
		}
		e.responseReason = "canary permission response failed/deadline exceeded; enforcement lost: " + err.Error()
	}
	e.result = "attempted"
	if decision == "deny" {
		e.result = "denied"
	}
	return e
}
func (a *Adapter) accept(ctx context.Context, s *session, e event) {
	defer releaseEvent(e)
	// Reply before proc reads, attribution, reporting or registry locks. No
	// workload/controller RPC lies on the permission response path.
	result := "observed"
	if e.permission {
		if e.result == "" {
			e = a.respond(ctx, s, e)
		}
		if e.responseReason != "" {
			s.gap(e.responseReason)
			return
		}
		result = e.result
	}
	if e.object == (Object{}) && e.fd >= 0 {
		object, err := eventObject(e.fd)
		if err != nil {
			s.gap("canary event object unavailable: " + err.Error())
			return
		}
		e.object = object
	}
	if e.invalidated {
		s.gap("canary object renamed, deleted or changed; reprobe required")
		return
	}
	s.mu.Lock()
	if s.witnessReady != nil && e.object == s.witness && (e.pid == 0 || e.pid == s.self.PID) {
		close(s.witnessReady)
		s.witnessReady = nil
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	start := eventStart(e)
	if e.pid == s.self.PID && start == s.self.StartTicks {
		return
	}
	o := source.Observation{Kind: "canary.access", Result: result, PID: e.pid, PIDStartTicks: start, ObjectDevice: e.object.Device, ObjectInode: e.object.Inode, Payload: map[string]string{"mechanism": s.transport.Mechanism(), "time_scope": "dequeue; kernel event time unavailable"}}
	if !s.emit(o) {
		s.gap("canary downstream rejection; reprobe required")
	}
}
func (a *Adapter) Health(ctx context.Context) (source.Health, error) {
	if err := a.acquire(ctx); err != nil {
		return source.Health{}, err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.run
	a.mu.Unlock()
	if s == nil {
		return source.Health{}, errors.New("canary session stopped")
	}
	select {
	case <-s.joined:
		return source.Health{}, errors.New("canary reader exited")
	default:
	}
	if err := s.registry.check(); err != nil {
		s.gap(err.Error())
	}
	s.mu.Lock()
	lost := s.loss
	s.mu.Unlock()
	if lost == 0 {
		if err := a.rotate(ctx, s); err != nil {
			s.gap("canary rotation/watch update failed: " + err.Error())
		} else if err := a.verify(ctx, s); err != nil {
			s.gap(err.Error())
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return source.Health{Healthy: s.loss == 0, Reason: s.transport.Mechanism() + "; " + s.reason, CheckedAt: time.Now(), SensorLoss: s.loss}, nil
}
func (a *Adapter) rotate(ctx context.Context, s *session) error {
	now := a.clock()
	var removed, kept []*file
	for _, f := range s.registry.files {
		if !f.expires.IsZero() && !now.Before(f.expires) {
			removed = append(removed, f)
		} else {
			kept = append(kept, f)
		}
	}
	if now.Sub(s.rotated) >= a.options.RotateEvery {
		a.clearProofs(s)
		created, err := s.registry.create(ctx)
		if err != nil {
			return err
		}
		for _, f := range kept {
			if f.expires.IsZero() {
				f.expires = now.Add(a.options.RetainFor)
			}
		}
		kept = append(kept, created...)
		s.rotated = now
	}
	if len(removed) == 0 && len(kept) == len(s.registry.files) {
		return nil
	}
	a.clearProofs(s)
	// Keep ownership of every created/retiring fd even if a watch update fails.
	s.registry.files = append(append([]*file{}, kept...), removed...)
	if err := s.transport.Watch(kept); err != nil {
		return err
	}
	if a.watchObjects != nil {
		if err := a.watchObjects(ctx, objects(kept)); err != nil {
			return err
		}
	}
	s.registry.files = kept
	if err := s.registry.remove(removed); err != nil {
		return err
	}
	a.publishObjects(s)
	return nil
}
func (a *Adapter) Stop(ctx context.Context) error {
	if err := a.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.run
	a.mu.Unlock()
	if s == nil {
		return nil
	}
	s.invalid.Store(true)
	a.clearProofs(s)
	s.cancel()
	s.transport.Close()
	select {
	case <-s.joined:
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.witnessOpen != nil {
		select {
		case <-s.witnessOpen:
			s.witnessOpen = nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// Keep the directory locks/files until the native watch set is removed.
	if a.watchObjects != nil {
		if err := a.watchObjects(ctx, nil); err != nil {
			return err
		}
	}
	err := s.registry.close()
	a.mu.Lock()
	a.run = nil
	a.views = map[string][]view{}
	a.mu.Unlock()
	return err
}
func (a *Adapter) RefreshView(ctx context.Context, ref string, init hostproc.Identity) View {
	v := View{At: a.clock()}
	if err := a.acquire(ctx); err != nil {
		v.Reason = err.Error()
		return v
	}
	defer func() { <-a.gate }()
	a.mu.Lock()
	s := a.run
	a.mu.Unlock()
	contradicted := false
	if s == nil {
		v.Reason = "canary registry stopped"
	} else {
		if s.invalid.Load() {
			v.Reason = "canary watcher has an unresolved gap"
		} else {
			err := s.registry.check()
			if err == nil {
				err = a.measureView(ctx, s.registry, init)
			}
			if err == nil {
				err = ctx.Err()
			}
			if err != nil {
				v.Reason = err.Error()
				if errors.Is(err, errRegistryIntegrity) {
					s.gap(v.Reason)
				}
				contradicted = errors.Is(err, errTargetVisible)
			} else {
				v.Ready = true
				v.At = a.clock() // completed measurement; never backdate proof across gate/I/O waits
				v.ValidUntil = v.At.Add(ViewFreshFor)
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if s == nil || s.invalid.Load() {
		return v
	}
	if _, ok := a.latest[ref]; !ok && len(a.latest) >= 256 {
		v.Ready = false
		v.Reason = "canary target view capacity exceeded"
		return v
	}
	// A failed measurement is status, not a new proof or a renewal. Keep all
	// prior unexpired leases; repeated failures cannot evict them from the ring.
	var history []view
	if !contradicted {
		for _, previous := range a.views[ref] {
			if a.clock().Before(previous.ValidUntil) {
				history = append(history, previous)
			}
		}
	}
	if v.Ready {
		history = append(history, view{v, init})
	}
	if len(history) > 8 {
		history = history[len(history)-8:]
	}
	a.views[ref] = history
	a.latest[ref] = v
	return v
}
func (a *Adapter) View(ref string) View {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.run == nil {
		return View{Reason: "canary registry stopped"}
	}
	if a.run.invalid.Load() {
		return View{Reason: "canary registry/watcher has an unresolved gap"}
	}
	v, ok := a.latest[ref]
	if !ok {
		return View{Reason: "host-only canary absence not measured for this target"}
	}
	if !a.clock().Before(v.ValidUntil) {
		v.Ready = false
		if v.Reason == "" {
			v.Reason = "canary mount-view proof expired"
		}
	}
	return v
}
func (a *Adapter) Forget(ref string) {
	a.mu.Lock()
	delete(a.views, ref)
	delete(a.latest, ref)
	a.mu.Unlock()
}
func (a *Adapter) known(ctx context.Context, o Object) *objectIndex {
	if ctx.Err() != nil || o.Device == 0 || o.Inode == 0 {
		return nil
	}
	index := a.index.Load()
	if index == nil || index.session.invalid.Load() {
		return nil
	}
	expires, ok := index.objects[o]
	if !ok || !expires.IsZero() && !a.clock().Before(expires) || ctx.Err() != nil || index.session.invalid.Load() || index != a.index.Load() {
		return nil
	}
	return index
}
func (a *Adapter) Known(ctx context.Context, o Object) bool { return a.known(ctx, o) != nil }
func (a *Adapter) Proof(ctx context.Context, ref string, o Object, eventAt time.Time) *Proof {
	if eventAt.IsZero() {
		return nil
	}
	index := a.known(ctx, o)
	// Only cache publication uses mu, never lifecycle I/O. Refuse proof during
	// contention rather than waiting past the caller's budget.
	if index == nil || !a.mu.TryRLock() {
		return nil
	}
	defer a.mu.RUnlock()
	if ctx.Err() != nil || index != a.index.Load() || index.session.invalid.Load() {
		return nil
	}
	for i := len(a.views[ref]) - 1; i >= 0; i-- {
		v := a.views[ref][i].View
		if v.Ready && !eventAt.Before(v.At) && eventAt.Before(v.ValidUntil) && a.clock().Before(v.ValidUntil) {
			if ctx.Err() != nil || index.session.invalid.Load() {
				return nil
			}
			return &Proof{o, v.At, v.ValidUntil}
		}
	}
	return nil
}
