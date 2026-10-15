---
# sady-cwad
title: Validate daemon end to end on supported host modes
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-10-14T11:40:13Z
parent: sady-hhq1
blocked_by:
    - sady-ntrg
    - sady-icjo
    - sady-32z0
    - sady-4f5k
    - sady-4cm5
    - sady-4zg8
---

Exercise the full daemon against real Podman on representative rootful and rootless hosts, publish a capability and degradation matrix, and gate release on containment and evidence recovery scenarios.

## Acceptance
- [ ] Cover child host-namespace entry, denied setns, canary access, cgroup migration and name reuse.
- [ ] Prove one mount/unshare/denial and inotify-only access cannot auto-act.
- [ ] Inject source drops, daemon crash, collector outage, audit policy change and spool exhaustion.
- [ ] Report unavailable host mechanisms as skipped with reasons, not as passing tests.

## Service packaging validation
Run the real rootful/rootless cases through the packaged sady.service as well as the foreground daemon. Verify root-owned binary/config/ancestor permissions, socket group plus SO_PEERCRED authorization, stop/start/restart of bound live and frozen targets, v2 upgrade mismatch handling, state/outbox retention and collector deadman alerts during downtime. The packaging slice has deterministic lifecycle/socket recovery tests and a foreground SIGTERM smoke; privileged systemd activation and real Podman are not claimed by those tests.
