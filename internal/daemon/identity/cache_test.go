package identity

import (
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/sloth/sady/internal/hostproc"
)

type countedReader struct {
	Reader
	identities, cgroups, namespaces, objects int
}

func (r *countedReader) Identity(pid int) (hostproc.Identity, error) {
	r.identities++
	return r.Reader.Identity(pid)
}
func (r *countedReader) Cgroup(pid int) (string, error) {
	r.cgroups++
	return r.Reader.Cgroup(pid)
}
func (r *countedReader) Namespaces(pid int) (map[string]string, error) {
	r.namespaces++
	return r.Reader.Namespaces(pid)
}
func (r *countedReader) CgroupObjectID(cg string) (uint64, error) {
	r.objects++
	return r.Reader.CgroupObjectID(cg)
}

func TestFactCacheHasFixedExpiryAndChecksIncarnationOnEveryHit(t *testing.T) {
	tr, r, now, _ := trackerFixture(t)
	reads := &countedReader{Reader: r}
	tr.reader = reads
	obs := observation(100, 1000)
	obs.CgroupID = 10100
	initial := tr.nodes[key{100, 1000}].checkedAt
	for i := 0; i < 100; i++ {
		a := tr.Handle(t.Context(), obs)
		if a.Confidence != "matched" || !a.FactsAt.Equal(initial) || !a.FactsValidUntil.Equal(initial.Add(FactFreshFor)) {
			t.Fatalf("cache altered evidence time: %+v", a)
		}
	}
	if reads.identities != 100 || reads.namespaces != 0 || reads.cgroups != 0 || reads.objects != 0 || tr.Status().FactCacheHits != 100 {
		t.Fatalf("facts were not amortized: %+v", reads)
	}
	// A hot identity cannot extend the membership cache lifetime. At the
	// exact boundary a migration must be independently detected.
	r.set(100, 1, 1000, "0::/outside")
	*now = initial.Add(FactFreshFor)
	if a := tr.Handle(t.Context(), obs); a.Confidence != "ambiguous" || !a.Migrated {
		t.Fatalf("expired membership reused: %+v", a)
	}
	if reads.namespaces != 1 {
		t.Fatal("expiry did not force a new namespace read")
	}
	// PID reuse is checked even inside a newly populated cache interval.
	r.set(100, 1, 9000, "0::/outside")
	if a := tr.Handle(t.Context(), obs); a.Confidence != "unknown" || !tr.nodes[key{100, 1000}].reused {
		t.Fatalf("cached reused identity survived: %+v", a)
	}
}

func TestTransitionsAndRawContradictionsBypassFactCache(t *testing.T) {
	for _, kind := range []string{"process.exec", "process.exit", "process.cgroup", "process.namespace", "namespace.change"} {
		t.Run(kind, func(t *testing.T) {
			tr, r, _, _ := trackerFixture(t)
			reads := &countedReader{Reader: r}
			tr.reader = reads
			obs := observation(100, 1000)
			obs.CgroupID, obs.Kind = 10100, kind
			tr.Handle(t.Context(), obs)
			if reads.namespaces != 1 {
				t.Fatal("transition reused stale namespace facts")
			}
		})
	}
	for _, evidence := range []string{"cgroup", "namespace"} {
		t.Run(evidence, func(t *testing.T) {
			tr, r, _, _ := trackerFixture(t)
			reads := &countedReader{Reader: r}
			tr.reader = reads
			obs := observation(100, 1000)
			obs.CgroupID = 10100
			if evidence == "cgroup" {
				obs.CgroupID++
			} else {
				obs.NamespaceIDs = map[string]uint64{"mnt": 98765}
			}
			if a := tr.Handle(t.Context(), obs); a.Confidence != "ambiguous" || reads.namespaces != 1 {
				t.Fatalf("raw contradiction accepted cached facts: %+v", a)
			}
		})
	}
}

type incarnationErrorReader struct{ Reader }

func (r incarnationErrorReader) Identity(int) (hostproc.Identity, error) {
	return hostproc.Identity{}, fmt.Errorf("replacement lifecycle detected: %w", ErrPIDReused)
}

type advancingParentReader struct {
	Reader
	now      *time.Time
	advanced bool
}

func (r *advancingParentReader) Identity(pid int) (hostproc.Identity, error) {
	if pid == 100 && !r.advanced {
		*r.now = r.now.Add(2 * FactFreshFor)
		r.advanced = true
	}
	return r.Reader.Identity(pid)
}

func TestFactsExpiringBeforeCommitAreRefreshed(t *testing.T) {
	tr, r, now, _ := trackerFixture(t)
	r.set(101, 100, 1001, "0::/agent")
	tr.reader = &advancingParentReader{Reader: r, now: now}
	obs := observation(101, 1001)
	obs.Kind, obs.ParentPID, obs.ParentStartTicks = "process.fork", 100, 1000
	if a := tr.Handle(t.Context(), obs); a.Confidence != "matched" || !a.FactsAt.Equal(*now) {
		t.Fatalf("expired child facts were not refreshed after parent read stalled: %+v", a)
	}
	if !tr.nodes[key{101, 1001}].checkedAt.Equal(*now) {
		t.Fatal("expired child facts populated the live graph")
	}
}

func TestReuseSentinelMarksNodeWithoutDependingOnMessageText(t *testing.T) {
	tr, r, _, _ := trackerFixture(t)
	r.set(100, 1, 9000, "0::/agent")
	if _, err := tr.read(t.Context(), hostproc.Identity{PID: 100, StartTicks: 1000}); !errors.Is(err, ErrPIDReused) {
		t.Fatalf("read did not expose reuse sentinel: %v", err)
	}
	tr.reader = incarnationErrorReader{Reader: r}
	obs := observation(100, 1000)
	obs.Kind = "process.exec"
	if a := tr.Handle(t.Context(), obs); a.Confidence != "unknown" || !tr.nodes[key{100, 1000}].reused {
		t.Fatal("wrapped sentinel with different wording did not mark reuse")
	}
}

func TestAlertRingWrapUpdateAndDetachedStatus(t *testing.T) {
	tr, _, now, _ := trackerFixture(t)
	for i := 0; i < MaxPending+5; i++ {
		obs := observation(0, 0)
		obs.ID = fmt.Sprintf("ring-%d", i)
		tr.Handle(t.Context(), obs)
	}
	alerts := tr.Alerts()
	if len(alerts) != MaxPending || alerts[0].ID != "ring-5" || alerts[MaxPending-1].ID != fmt.Sprintf("ring-%d", MaxPending+4) || len(tr.alertIndex) != MaxPending {
		t.Fatal("ring lost its bound or chronological order")
	}
	obs := observation(0, 0)
	obs.ID = "ring-5"
	*now = now.Add(time.Millisecond)
	tr.Handle(t.Context(), obs)
	alerts = tr.Alerts()
	if len(alerts) != MaxPending || alerts[0].ID != "ring-5" || !alerts[0].At.Equal(*now) {
		t.Fatal("ring update inserted a duplicate")
	}
	alerts[0].Attribution.Evidence[0] = "mutated"
	if tr.Alerts()[0].Attribution.Evidence[0] == "mutated" {
		t.Fatal("status exposed mutable graph data")
	}
}

func TestCompleteLifecycleEvidenceUsesFixedLeaseWithoutLosingChecks(t *testing.T) {
	for _, kind := range []string{"process.exec", "process.exit"} {
		t.Run(kind, func(t *testing.T) {
			tr, r, now, _ := trackerFixture(t)
			reads := &countedReader{Reader: r}
			tr.reader = reads
			obs := observation(100, 1000)
			obs.Kind = kind
			obs.CgroupID = 10100
			obs.NamespaceIDs = maps.Clone(tr.nodes[key{100, 1000}].ns)
			initial := tr.nodes[key{100, 1000}].checkedAt
			a := tr.Handle(t.Context(), obs)
			if a.Confidence != "matched" || !a.FactsAt.Equal(initial) || !a.FactsValidUntil.Equal(initial.Add(FactFreshFor)) || reads.identities != 1 || reads.namespaces != 0 {
				t.Fatalf("complete lifecycle extended/ignored lease: %+v reads=%+v", a, reads)
			}
			// A contradictory event requires fresh independent namespace evidence.
			obs.NamespaceIDs["mnt"]++
			if a := tr.Handle(t.Context(), obs); a.Confidence != "ambiguous" || reads.namespaces != 1 {
				t.Fatalf("contradiction borrowed prior facts: %+v", a)
			}
			obs.NamespaceIDs = maps.Clone(tr.nodes[key{100, 1000}].ns)
			r.set(100, 1, 1000, "0::/outside")
			*now = initial.Add(FactFreshFor)
			if a := tr.Handle(t.Context(), obs); a.Confidence != "ambiguous" || !a.Migrated {
				t.Fatalf("expiry concealed migration: %+v", a)
			}
			r.set(100, 1, 9000, "0::/outside")
			if a := tr.Handle(t.Context(), obs); a.Confidence != "unknown" || !tr.nodes[key{100, 1000}].reused {
				t.Fatalf("complete lifecycle concealed reuse: %+v", a)
			}
		})
	}
}
