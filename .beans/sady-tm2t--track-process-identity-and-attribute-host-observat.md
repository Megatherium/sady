---
# sady-tm2t
title: Track process identity and attribute host observations
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-30T05:07:24Z
parent: sady-hhq1
blocked_by:
    - sady-uicy
    - sady-zdt1
---

Build the host PID/start-time graph, cgroup and namespace mapping, fork/exec/exit updates and proc reconciliation. Resolve observations as matched, ambiguous or unknown; retain host alerts when attribution is uncertain.

## Acceptance
- [x] Attribute children and detect cgroup migration without assuming ancestry is infallible.
- [x] Reject PID reuse, stale cgroup path and shared UID/auid as sole evidence.
- [x] Support cgroup v2 and report v1 cross-hierarchy ambiguity.
- [x] Test dropped fork events, rapid exit and client/daemon restart.

## Note from sady-zdt1 review

Observations already carry source/run/session/sequence provenance and raw process evidence (PID, start ticks, cgroup, namespace IDs) with no source-supplied target field. The attribution worker built here should consume supervisor Next() and flip Target.AttributionReady per store; until it exists, event coverage stays unmet even with healthy sources, and emitting adapters will self-degrade on the unconsumed shared queue (see the note on sady-32z0).


## Summary of Changes

Added a bounded host PID/start-time graph with independent cgroup/namespace reads, validated durable init roots, and fork/exec/exit updates. Shared proc censuses recover missed lifecycle events and track known tasks after reparenting or cgroup migration. PID reuse, stale roots, shared groups, v1 hierarchy disagreements and unsupported evidence stay unknown/ambiguous; UID, auid and ancestry alone never assign a target.

The daemon now consumes Supervisor.Next(), retains bounded unknown observations for later reconciliation, logs raw provenance, and exposes graph health plus per-target readiness and potentially uncontained counts. Recent host alert summaries are root-only. Source loss and restart disarm readiness until fresh reconciliation; event coverage still requires an actual healthy scoped adapter. No action authority was added.

Documented graph/history bounds and remaining transient-process gaps. Regression tests cover dropped forks, rapid exit, PID reuse and retry, migration, v1/shared groups, parent-target checks, capacity/byte limits, loss, queue draining, status authorization and daemon restart; existing binding tests cover operation without a client. Full go test ./..., go vet ./..., and daemon/hostproc/verify race checks passed.
