---
# sady-tm2t
title: Track process identity and attribute host observations
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-29T20:55:54Z
parent: sady-hhq1
blocked_by:
    - sady-uicy
    - sady-zdt1
---

Build the host PID/start-time graph, cgroup and namespace mapping, fork/exec/exit updates and proc reconciliation. Resolve observations as matched, ambiguous or unknown; retain host alerts when attribution is uncertain.

## Acceptance
- [ ] Attribute children and detect cgroup migration without assuming ancestry is infallible.
- [ ] Reject PID reuse, stale cgroup path and shared UID/auid as sole evidence.
- [ ] Support cgroup v2 and report v1 cross-hierarchy ambiguity.
- [ ] Test dropped fork events, rapid exit and client/daemon restart.

## Note from sady-zdt1 review

Observations already carry source/run/session/sequence provenance and raw process evidence (PID, start ticks, cgroup, namespace IDs) with no source-supplied target field. The attribution worker built here should consume supervisor Next() and flip Target.AttributionReady per store; until it exists, event coverage stays unmet even with healthy sources, and emitting adapters will self-degrade on the unconsumed shared queue (see the note on sady-32z0).
