package service

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/sloth/sady/internal/daemon/collector"
	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
)

func (s *Service) openCollector() error {
	c := s.Config.Collector
	if c.URL == "" {
		return nil
	}
	outbox, err := collector.Open(filepath.Join(s.Config.StateDir, "collector"), s.bootID, c.MaxSpoolBytes)
	if err != nil {
		return err
	}
	sender, err := collector.NewSender(outbox, c.URL, c.TokenFile, c.CAFile, c.Heartbeat.Duration, s.collectorHeartbeat)
	if err != nil {
		_ = outbox.Close()
		return err
	}
	s.outbox, s.sender = outbox, sender
	// Recovered identity/action state is itself evidence. This also supplies
	// the initial baseline when an operator first enables remote delivery.
	records, err := s.snapshotLocked()
	if err != nil {
		return err
	}
	for _, record := range records {
		_ = outbox.Append("registry_snapshot", record)
	}
	return nil
}
func (s *Service) collectorHeartbeat() any {
	type target struct {
		Ref        string          `json:"ref"`
		Phase      string          `json:"phase"`
		Reason     string          `json:"reason,omitempty"`
		Snapshot   *PollStatus     `json:"snapshot,omitempty"`
		Evaluation ruleeval.Status `json:"evaluation"`
	}
	s.mu.Lock()
	targets := make([]target, 0, len(s.targets))
	for _, t := range s.targets {
		targets = append(targets, target{Ref: t.Key.String(), Phase: t.Phase, Reason: t.Reason, Snapshot: s.pollStatusLocked(t, time.Now()), Evaluation: s.rules.Status(t.Key.String())})
	}
	journal := s.journalHealth()
	s.mu.Unlock()
	return struct {
		Sources   []source.Status  `json:"sources"`
		Targets   []target         `json:"targets"`
		Journal   JournalHealth    `json:"journal"`
		Identity  identity.Health  `json:"identity"`
		Collector collector.Status `json:"collector"`
	}{s.sourceStatuses(), targets, journal, s.identities.Status(), s.outbox.Status()}
}
func (s *Service) queueCollector(kind string, payload any) {
	if s.outbox != nil {
		_ = s.outbox.Queue(kind, payload)
	}
}

type collectorSource struct {
	s      *Service
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan error
}

func (*collectorSource) Name() string { return "collector" }
func (c *collectorSource) Probe(ctx context.Context) (source.Probe, error) {
	if err := ctx.Err(); err != nil {
		return source.Probe{}, err
	}
	p := source.Probe{Scope: source.Scope{Host: true}, Capabilities: []source.Capability{{Objective: source.RemoteDelivery, Mode: source.Delivery}}}
	p.Available = c.s.outbox != nil && c.s.sender != nil
	if !p.Available {
		p.Reason = "authenticated durable collector is not opened"
	}
	return p, nil
}
func (c *collectorSource) Start(ctx context.Context, _ source.Emit) (source.Activation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s.sender == nil {
		return source.Activation{}, context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return source.Activation{}, err
	}
	if c.cancel != nil {
		return source.Activation{}, fmt.Errorf("collector worker is already running")
	}
	runCtx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.done = make(chan error, 1)
	ready := make(chan struct{})
	go func() { c.s.sender.Run(runCtx, ready); c.done <- nil; close(c.done) }()
	select {
	case <-ready:
		return source.Activation{Evidence: "durable delivery worker running; authenticated heartbeat acknowledgement gates health", Done: c.done}, nil
	case <-ctx.Done():
		cancel()
		return source.Activation{}, ctx.Err()
	}
}
func (c *collectorSource) Health(ctx context.Context) (source.Health, error) {
	if err := ctx.Err(); err != nil {
		return source.Health{}, err
	}
	if c.s.outbox == nil {
		return source.Health{CheckedAt: time.Now(), Reason: "collector disabled"}, nil
	}
	s := c.s.outbox.Status()
	reason := s.Error
	if reason == "" && !s.Healthy {
		reason = "fresh acknowledged heartbeat, non-full spool and acknowledged loss report required"
	}
	return source.Health{CheckedAt: time.Now(), Healthy: s.Healthy, Reason: reason, SensorLoss: s.Dropped + s.RecoveryLoss, ResyncedAt: s.LastAck}, nil
}
func (c *collectorSource) Stop(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel == nil {
		return nil
	}
	c.cancel()
	select {
	case <-c.done:
		c.cancel = nil
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
