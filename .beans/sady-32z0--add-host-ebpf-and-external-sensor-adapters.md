---
# sady-32z0
title: Add host eBPF and external sensor adapters
status: todo
type: task
priority: normal
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-09-30T05:43:23Z
parent: sady-hhq1
blocked_by:
    - sady-zdt1
    - sady-tm2t
    - sady-rsy3
---

Implement a tested host kernel event adapter for target-relevant syscalls, process lifecycle and resolved object evidence, with a documented external Falco/Tetragon output adapter when available. Preserve loss counters and honest coverage limits.

## Acceptance
- [ ] Attach and receive a safe test event before declaring active coverage.
- [ ] Normalize PID/start time, cgroup and namespace evidence without trusting raw path strings.
- [ ] Count ring/perf buffer overflow and disarm rules that lose required fields.
- [ ] Verify an external feed's actual schema and health rather than assuming generic gRPC.

## Note from sady-zdt1 review

The source supervisor currently has no observation consumer: with a real adapter emitting, the 128-slot shared queue fills, forwarders block, per-source ingress overflows, and every source degrades to queue-overflow until an operator reprobe. Fail-closed by design, but whichever lands first (this bean or the attribution worker) must add the Next() consumer or an explicit drain policy in the same change.

## Note from sady-tm2t review

The eBPF adapter is the first high-volume producer, and the attribution consumer is currently a serial loop doing roughly a dozen proc reads per observation. Resolve sady-rsy3 (fact caching, burst tolerance, volume-aware logging) before or together with this slice, and include a burst-scale test with the real adapter.
