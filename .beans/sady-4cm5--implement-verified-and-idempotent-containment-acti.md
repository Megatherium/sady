---
# sady-4cm5
title: Implement verified and idempotent containment actions
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-10-14T08:57:04Z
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
- [x] Default observe-only; only allowlisted critical rules with matched identity can auto-act.
- [x] Persist intent before action and verify v2 frozen state, v1 freezer state or engine pause by ID.
- [x] Retry an incident idempotently; name reuse and duplicate events cannot redirect action.
- [x] Report tasks already outside the target cgroup and never claim guaranteed escape containment.

## Containment ownership handoff

- [x] In the same change that enables verified daemon interdiction for bound targets, remove the CLI local breach action for those targets and test that exactly one actor acts. Keep the local action for local-only targets.
## Summary of Changes

Implemented a separate verified engine pause/kill executor with durable exact-target intents, persisted host init anchors, four-second total attempts and per-call store deadlines. The executor validates boot/launch/start/labels/command, host PID/start ticks and exact non-root cgroup membership, excludes host/daemon cgroups, and verifies fresh engine readback. Pending crash retries first check the desired state; completed/uncertain/reset decisions do not auto-rearm. Target-wide action latches prevent simultaneous decisions from different rules, with untrusted status and escaped-task counts plus explicit remaining uncertainty.

Bound launches now transfer breach action ownership to the daemon (including observe-only policy). Protocol v2 rejects old local-action launchers; managed attachments and uncertain bind replies suppress another local actor. Local-only launches and explicitly rejected non-strict binds retain their local action. Root unfreeze has a durable intent and verified ID readback; reset/unfreeze serialize with execution and unfreeze preserves the breach latch.

Validation: full serial Go suite, action/client/protocol/monitor race checks, focused service action/candidate race checks, and go vet pass. Regression checks cover one combined CLI/daemon actor, journal failure, crash before/after action, identity/cgroup/name reuse, policy gates, deadline degradation, reset serialization, unfreeze, escaped tasks and worker shutdown. Privileged live Podman pause/kill remains in sady-pgiq/sady-cwad; engine readback on a rootless store explicitly retains the owner's trust boundary. No direct cgroup writer or additional egress-cut backend is enabled.
