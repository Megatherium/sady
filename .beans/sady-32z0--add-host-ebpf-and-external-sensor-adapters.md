---
# sady-32z0
title: Add host eBPF and external sensor adapters
status: todo
type: task
priority: normal
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-09-29T14:53:51Z
parent: sady-hhq1
blocked_by:
    - sady-zdt1
    - sady-tm2t
---

Implement a tested host kernel event adapter for target-relevant syscalls, process lifecycle and resolved object evidence, with a documented external Falco/Tetragon output adapter when available. Preserve loss counters and honest coverage limits.

## Acceptance
- [ ] Attach and receive a safe test event before declaring active coverage.
- [ ] Normalize PID/start time, cgroup and namespace evidence without trusting raw path strings.
- [ ] Count ring/perf buffer overflow and disarm rules that lose required fields.
- [ ] Verify an external feed's actual schema and health rather than assuming generic gRPC.
