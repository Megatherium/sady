---
# sady-7p09
title: Refactor snapshot checks for per-target all-task polling
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-29T14:53:11Z
parent: sady-hhq1
blocked_by:
    - sady-uicy
---

Separate monitor launch/action from reusable verification. Move mount baseline ownership out of stateful verify.Verifier into a per-target record with capture time and trust level. Scan all attributable tasks by host PID plus start time while preserving sady verify behavior.

## Acceptance
- [ ] No verifier baseline leaks between targets and no post-start baseline claims pre-start safety.
- [ ] Report each scan's task count, unreadable tasks, timeout and last success.
- [ ] Detect a child in a host namespace, host UID mapping drift and PID reuse.
- [ ] Registered targets have one daemon action authority; local-only runs keep their configured action path.
