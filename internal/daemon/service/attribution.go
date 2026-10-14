package service

import (
	"context"
	"errors"
	"log/slog"
	"time"

	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/sensor/canary"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/hostproc"
	"github.com/sloth/sady/internal/verify"
)

type identityScan struct {
	snapshot identity.Snapshot
	roots    []identity.Root
}

const identityCensusInterval = 3 * time.Second

func (s *Service) queueIdentityCensus(c *verify.ProcCensus) {
	scan := identityScan{snapshot: identity.Snapshot{StartedAt: c.StartedAt, CapturedAt: c.CapturedAt, ValidUntil: c.ValidUntil, Processes: c.Processes(), Reason: c.Reason, Complete: c.Reason == "" && c.Unreadable == 0 && !c.TimedOut}}
	s.mu.Lock()
	for key, target := range s.targets {
		if target.Phase != "monitoring" {
			continue
		}
		init := hostproc.Identity{PID: target.InitPID}
		if slot := s.polls[key]; slot != nil {
			init = slot.durable.Init
		}
		scan.roots = append(scan.roots, identity.Root{Ref: target.Key.String(), StoreID: target.Key.StoreID, BootID: target.Key.BootID, Init: init, CgroupPath: target.CgroupPath})
	}
	s.lastIdentityCensus = time.Now()
	s.mu.Unlock()
	// One latest pending reconciliation, never a host-census backlog. Target
	// field scans start immediately and do not wait for graph reconciliation.
	select {
	case s.identityScans <- scan:
	default:
		select {
		case <-s.identityScans:
		default:
		}
		select {
		case s.identityScans <- scan:
		default:
		}
	}
}
func (s *Service) reconcileIdentities(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case scan := <-s.identityScans:
			s.identities.Reconcile(ctx, scan.snapshot, scan.roots)
		}
	}
}
func (s *Service) consumeObservations(ctx context.Context) {
	s.identities.SetRunning(true)
	defer s.identities.SetRunning(false)
	logs := newObservationLogger(slog.Default())
	defer logs.flush(context.WithoutCancel(ctx))
	wait, cancelWait := context.WithTimeout(ctx, time.Second)
	defer cancelWait()
	for {
		obs, err := s.sources.Next(wait)
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			logs.flushDue(ctx, time.Now())
			cancelWait()
			wait, cancelWait = context.WithTimeout(ctx, time.Second)
			continue
		}
		if err != nil {
			cancelWait()
			return
		}
		if s.consumeNetwork(ctx, obs) {
			continue
		}
		call, cancel := context.WithTimeout(ctx, verify.ScanTimeout)
		if s.canaries != nil && obs.ObjectDevice != 0 && obs.ObjectInode != 0 {
			lookup, done := context.WithTimeout(call, canary.LookupTimeout)
			known := s.canaries.Known(lookup, canary.Object{Device: obs.ObjectDevice, Inode: obs.ObjectInode})
			done()
			if known {
				if canary.SelfObservation(obs) {
					cancel()
					continue
				}
				if obs.Kind == "operation" && obs.Payload["operation"] == "open" {
					obs.Kind = "canary.access"
				}
			}
		}
		attribution := s.identities.Handle(call, obs)
		cancel()
		s.reduceObservation(ctx, obs, attribution)
		if !ruleeval.IsLifecycle(obs.Kind) || attribution.Confidence != "matched" || attribution.Migrated {
			s.queueCollector("observation", struct {
				Observation source.Observation   `json:"observation"`
				Attribution identity.Attribution `json:"attribution"`
			}{obs, attribution})
		}
		logs.record(ctx, obs, attribution, time.Now())
	}
}
