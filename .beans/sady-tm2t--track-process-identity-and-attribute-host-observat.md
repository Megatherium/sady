---
# sady-tm2t
title: Track process identity and attribute host observations
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-29T14:53:11Z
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
