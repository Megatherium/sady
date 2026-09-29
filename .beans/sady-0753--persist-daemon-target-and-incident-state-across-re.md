---
# sady-0753
title: Persist daemon target and incident state across restart
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:10Z
updated_at: 2026-09-29T14:53:10Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
    - sady-uicy
---

Implement the single-writer journal and target registry state machine from docs/daemon.md. Persist binding, lifecycle, incident intent and action result before side effects, and reconcile with authorized Podman stores after restart.

## Acceptance
- [ ] Recover complete records and detect a torn or corrupt tail without inventing clean state.
- [ ] Preserve immutable target identity, pending incidents and operator reset state across restart.
- [ ] Expire abandoned prepare records and distinguish unbound from stopped targets.
- [ ] Exercise crash points before and after binding and action intent.
