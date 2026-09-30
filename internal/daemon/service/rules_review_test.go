package service

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	ruleeval "github.com/sloth/sady/internal/daemon/evaluate"
	"github.com/sloth/sady/internal/daemon/identity"
	"github.com/sloth/sady/internal/daemon/source"
	"github.com/sloth/sady/internal/spec"
)

func referenceFixture() map[string]string {
	result := map[string]string{}
	for i, name := range []string{"mnt", "pid", "net", "uts", "ipc", "cgroup", "user"} {
		result[name] = fmt.Sprintf("%s:[%d]", name, i+1)
	}
	return result
}

func TestHostReferenceRefreshAndGapTransitionsAreLoggedOnce(t *testing.T) {
	s, inv := sourceService(t)
	target, _ := bindForPolling(t, s, inv)
	handler := &captureHandler{}
	previous := slog.Default()
	slog.SetDefault(slog.New(handler))
	defer slog.SetDefault(previous)
	partial := true
	reads := 0
	s.readHostNamespaces = func(pid int) (map[string]string, error) {
		if pid != 1 {
			t.Fatal("host reference used another PID")
		}
		reads++
		ns := referenceFixture()
		if partial {
			delete(ns, "mnt")
		}
		return ns, nil
	}
	count := func(rule string) int {
		n := 0
		for _, entry := range handler.snapshot() {
			if entry.message == "daemon rule finding" && entry.attrs["rule_id"] == rule {
				n++
			}
		}
		return n
	}
	for i := 0; i < 10; i++ {
		s.refreshRuleCoverage(t.Context())
	}
	if reads != 10 || count("coverage.host_namespace_reference") != 1 || count("coverage.source") != 1 {
		t.Fatalf("steady coverage warnings: reads=%d logs=%+v", reads, handler.snapshot())
	}
	status := s.rules.Status(target.Key.String())
	if len(status.ActiveGaps) == 0 {
		t.Fatal("suppression hid current gaps from status")
	}
	partial = false
	s.refreshRuleCoverage(t.Context())
	for _, gap := range s.rules.Status(target.Key.String()).ActiveGaps {
		if gap.RuleID == "coverage.host_namespace_reference" {
			t.Fatal("complete reread left gap active")
		}
	}
	partial = true
	s.refreshRuleCoverage(t.Context())
	if count("coverage.host_namespace_reference") != 2 {
		t.Fatal("relapse was not logged")
	}
	// Error returns disarm the reference even if they also contain all IDs.
	s.readHostNamespaces = func(int) (map[string]string, error) { return referenceFixture(), errors.New("read interrupted") }
	s.refreshRuleCoverage(t.Context())
	if ruleeval.HostReferenceReady(s.hostNamespaces, s.hostReferenceAt, s.hostReferenceUntil, time.Now()) {
		t.Fatal("failed read supplied nomination authority")
	}
	// A cached complete reference expires even without another coverage tick.
	s.readHostNamespaces = func(int) (map[string]string, error) { return referenceFixture(), nil }
	s.refreshHostNamespaceReference(time.Now())
	old := s.hostNamespaces
	if !ruleeval.HostReferenceReady(old, s.hostReferenceAt, s.hostReferenceUntil, time.Now()) {
		t.Fatal("complete reference never armed")
	}
	s.refreshHostNamespaceReference(time.Now().Add(-ruleeval.HostNamespaceReferenceFreshFor))
	if ruleeval.HostReferenceReady(s.hostNamespaces, s.hostReferenceAt, s.hostReferenceUntil, time.Now()) {
		t.Fatal("expired reference still armed")
	}
	if old["mnt"] != 1 {
		t.Fatal("reread mutated a consumer's retained reference")
	}
}

func TestCandidateLatchesFollowTargetRetentionAndReplay(t *testing.T) {
	for _, deletion := range []string{"retention", "journal_delete"} {
		t.Run(deletion, func(t *testing.T) {
			s, inv, reopen := persistentFixture(t)
			target, _ := bindForPolling(t, s, inv)
			policy := spec.Default()
			s.reduceSnapshot(t.Context(), target, &policy, namespaceReport(time.Now()))
			if len(s.candidateLatches) != 1 || len(s.incidents) != 1 {
				t.Fatal("fixture did not latch")
			}
			oldLatch := target.Key.String() + "\x00boundary.host_namespace"
			// An unrelated retained target's latch must survive cleanup.
			retained := target
			retained.Key.ContainerID = strings.Repeat("b", 64)
			retained.Phase, retained.FinalizedAt = "finalized", time.Now()
			if err := s.persist("target", retained); err != nil {
				t.Fatal(err)
			}
			s.targets["mine:"+retained.Key.ContainerID] = retained
			incident := Incident{ID: "retained-candidate", Target: retained.Key, RuleID: "boundary.host_namespace", Phase: "candidate", Action: "log", IntentAt: time.Now()}
			if err := s.persist("incident", incident); err != nil {
				t.Fatal(err)
			}
			s.incidents[incident.ID] = incident
			s.candidateLatches[retained.Key.String()+"\x00"+incident.RuleID] = incident.ID
			if deletion == "retention" {
				target.Phase, target.FinalizedAt = "finalized", time.Now().Add(-finalizedRetention-time.Hour)
				if err := s.persist("target", target); err != nil {
					t.Fatal(err)
				}
				s.targets["mine:"+target.Key.ContainerID] = target
				s.mu.Lock()
				err := s.pruneFinalizedLocked(time.Now())
				s.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := s.candidateLatches[oldLatch]; ok {
					t.Fatal("retention leaked rule latch")
				}
				if s.rules.Status(target.Key.String()).Findings != 0 {
					t.Fatal("retention leaked correlation state")
				}
			} else {
				if err := s.persist("target_delete", targetDelete{StoreID: "mine", ContainerID: target.Key.ContainerID}); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = reopen()
			if _, ok := s.candidateLatches[oldLatch]; ok {
				t.Fatal("journal replay reconstructed a deleted target's latch")
			}
			if len(s.candidateLatches) != 1 || len(s.incidents) != 2 {
				t.Fatal("cleanup lost unrelated latch or historical incident evidence")
			}
			s.compactAtBytes = 1
			if err := s.CompactIfNeeded(); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = reopen()
			defer s.Close()
			if _, ok := s.candidateLatches[oldLatch]; ok || len(s.candidateLatches) != 1 {
				t.Fatal("compaction reintroduced pruned latch")
			}
		})
	}
}

func TestNamespaceReferenceConcurrentRefreshAndConsumer(t *testing.T) {
	s, _ := sourceService(t)
	// Race-check replacement alongside a namespace event with unknown identity;
	// it must keep a detached input proof without nominating any target.
	s.readHostNamespaces = func(int) (map[string]string, error) { return referenceFixture(), nil }
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			s.refreshHostNamespaceReference(time.Now())
		}
	}()
	for i := 0; i < 100; i++ {
		s.reduceObservation(t.Context(), source.Observation{Kind: "process.namespace"}, identity.Attribution{Confidence: "unknown"})
	}
	<-done
}
