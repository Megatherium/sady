---
# sady-cwad
title: Validate daemon end to end on supported host modes
status: in-progress
type: task
priority: high
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-10-15T08:09:48Z
parent: sady-hhq1
blocked_by:
    - sady-ntrg
    - sady-icjo
    - sady-32z0
    - sady-4f5k
    - sady-4cm5
    - sady-4zg8
    - sady-z3ap
---

Exercise the full daemon against real Podman on representative rootful and rootless hosts, publish a capability and degradation matrix, and gate release on containment and evidence recovery scenarios.

## Acceptance
- [ ] Cover child host-namespace entry, denied setns, canary access, cgroup migration and name reuse.
- [ ] Prove one mount/unshare/denial and inotify-only access cannot auto-act.
- [ ] Inject source drops, daemon crash, collector outage, audit policy change and spool exhaustion.
- [x] Report unavailable host mechanisms as skipped with reasons, not as passing tests (recorded environment and remaining host runs documented in docs/validation.md).

## Service packaging validation
Run the real rootful/rootless cases through the packaged sady.service as well as the foreground daemon. Verify root-owned binary/config/ancestor permissions, socket group plus SO_PEERCRED authorization, stop/start/restart of bound live and frozen targets, v2 upgrade mismatch handling, state/outbox retention and collector deadman alerts during downtime. The packaging slice has deterministic lifecycle/socket recovery tests and a foreground SIGTERM smoke; privileged systemd activation and real Podman are not claimed by those tests.

## Foreground validation progress (2026-10-15)

Added an opt-in real-Podman production-executable recovery workflow and published docs/validation.md with the host/capability/degradation matrix. Fedora 44, kernel 7.2.8, Podman 5.8.7, crun 1.28, UID 1000; no effective capabilities or passwordless sudo.

- [x] Real prepare/run/bind and CreateCommand compatibility on this engine version.
- [x] Real SO_PEERCRED operator rejection and protocol v1 refusal.
- [x] Graceful restart, SIGKILL/stale-socket replay, target key and outbox identity/cursor retention with crash-loss reporting.
- [x] Real TLS collector outage, expired deadman lease, 64 KiB spool exhaustion, strict remote-delivery refusal and acknowledged-loss recovery.
- [x] Operator-applied pause survives daemon stop/start; paused-state decoding fixed in sady-bb3o.
- [x] Name reuse during downtime leaves the original full-ID target uncertain.
- [x] Seven-program host BTF relocation check and native isolated nftables policy test.

Privileged daemon/rootful deployment, automatic critical containment, real boundary/denial/canary/migration events, sensor-loss/audit-policy injection and packaged systemd activation remain unexecuted. This environment cannot establish those release gates. The delegated init-cgroup topology discovered during action readback is unsupported and tracked by sady-z3ap; that action subtest is explicitly skipped rather than claiming containment success. User-owned daemon control/recovery results do not establish intended privileged host visibility. Keep this task and the epic open.
