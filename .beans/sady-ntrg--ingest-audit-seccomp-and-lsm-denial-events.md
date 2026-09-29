---
# sady-ntrg
title: Ingest audit, seccomp and LSM denial events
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

Add audit multicast ingest and optional owned audit rule installation, then parse seccomp, AppArmor and SELinux denials into normalized observations. Correlate by process identity with explicit unknown attribution.

## Acceptance
- [ ] Probe CAP_AUDIT_READ, audit state, rule mutability and lost/backlog counters.
- [ ] Manage only sady-owned rules when explicitly enabled; never override operator rules.
- [ ] Cover host syscall architectures and avoid auid-only or fictitious cgroup audit filters.
- [ ] Exercise denied escape attempts, ambiguous attribution and source loss.
