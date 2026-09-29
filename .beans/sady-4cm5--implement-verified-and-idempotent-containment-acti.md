---
# sady-4cm5
title: Implement verified and idempotent containment actions
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-09-29T14:53:52Z
parent: sady-hhq1
blocked_by:
    - sady-uicy
    - sady-0753
    - sady-1l6e
    - sady-rht2
    - sady-4f5k
---

Add an action executor behind persisted incident decisions. Re-inspect immutable target identity, verify exact cgroup, optionally cut verified egress, freeze or kill, and record the observed result and remaining uncertainty.

## Acceptance
- [ ] Default observe-only; only allowlisted critical rules with matched identity can auto-act.
- [ ] Persist intent before action and verify v2 frozen state, v1 freezer state or engine pause by ID.
- [ ] Retry an incident idempotently; name reuse and duplicate events cannot redirect action.
- [ ] Report tasks already outside the target cgroup and never claim guaranteed escape containment.
