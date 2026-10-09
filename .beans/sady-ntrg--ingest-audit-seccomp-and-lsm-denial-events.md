---
# sady-ntrg
title: Ingest audit, seccomp and LSM denial events
status: completed
type: task
priority: normal
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-10-09T14:35:53Z
parent: sady-hhq1
blocked_by:
    - sady-zdt1
    - sady-tm2t
---

Add audit multicast ingest and optional owned audit rule installation, then parse seccomp, AppArmor and SELinux denials into normalized observations. Correlate by process identity with explicit unknown attribution.

## Acceptance
- [x] Probe CAP_AUDIT_READ, audit state, rule mutability and lost/backlog counters.
- [x] Manage only sady-owned rules when explicitly enabled; never override operator rules.
- [x] Cover host syscall architectures and avoid auid-only or fictitious cgroup audit filters.
- [x] Exercise denied escape attempts, ambiguous attribution and source loss.

## Summary of Changes

Implemented the Linux kernel audit multicast adapter and registered it with the daemon. Admission requires audit read/control/write capabilities, enabled auditing, bounded state/rule queries and a fresh harmless kernel multicast witness. Health checks sample lost/backlog and policy state and verify fresh delivery; receive overflow, malformed/stale records, policy changes and downstream rejection leave a sticky coverage gap until reprobe.

Explicit audit management installs four session-owned EPERM/EACCES syscall rules for native and compat ABIs on amd64 and arm64. Exact rule verification, operator-policy comparison and candidate-before-send bookkeeping preserve operator rules through partial installs and uncertain acknowledgements. Cleanup deletes only this session's exact listed candidates and retains failed rollback work for retry. Observe mode accepts immutable rules and performs no rule mutation. No auditd registration, global deletion, audit enablement or backlog/lost reset is performed.

Bounded parsers normalize syscall permission failures, seccomp actions, AppArmor denials and SELinux AVCs. LOG/USER_NOTIF/TRACE and permissive AVC records do not claim a blocked operation. Architecture-specific decoding includes x86_64, ia32, x32, arm64 and ARM; unknown numbers remain numeric evidence. Managed x32 syscall coverage is excluded because its syscall numbers exceed the audit rule bitmap. Records lack event-time incarnation/cgroup proof, so attribution is explicitly unknown and the source grants no containment capability; PID/auid or later proc reads cannot invent proof.

Tests exercise denial fixtures, ABI differences, the actual identity/reducer path, ambiguous attribution, source loss, live-witness expiry, policy changes, parser/netlink budgets, immutable policy, partial installation and rollback failure/retry. Passed go test ./..., go test -race ./internal/daemon/sensor/audit -count=1, go vet ./... and git diff --check.

Privileged live multicast, managed-rule and real denial/overflow checks remain unverified here and are added to low-priority sady-pgiq. The opt-in SADY_TEST_AUDIT=1 test exercises non-managing live admission/health/stop. Documented limits include stale rules after a crash, excluded x32 managed coverage, and deferred path watches/audit-to-native incarnation correlation.
