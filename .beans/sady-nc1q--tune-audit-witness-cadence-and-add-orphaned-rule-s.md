---
# sady-nc1q
title: Tune audit witness cadence and add orphaned-rule sweep
status: completed
type: task
priority: normal
created_at: 2026-10-09T14:40:40Z
updated_at: 2026-10-09T14:48:10Z
parent: sady-hhq1
---

Review of sady-ntrg: the audit health witness sends an AUDIT_USER netlink message on every health tick (about every 5 seconds). The kernel multicasts USER records to all listeners, so a running auditd persists them: steady state is roughly 17,000 sady_audit_probe_* type-1100 records per day in the operator's audit trail (ausearch pollution, potential operator log-alerting triggers), and on hosts with audit rate limiting the dropped witnesses flap health into coverage gaps. Attach-time witnessing is right; the steady-state cadence is the problem.

Separately, managed rules stranded by a daemon crash stay installed until hand-cleaned with auditctl. The daemon holds the state-dir flock, so exactly one daemon instance exists per state directory: a start-time sweep deleting rules whose filter key starts with the sady_ prefix and whose session is not the current one would be safe.

## Acceptance
- [x] Health witnessing runs at a lower cadence (or is documented alongside an auditd filter example) with explicit staleness semantics, so steady state no longer writes a USER record to the host audit log every 5 seconds.
- [x] The rate-limit interaction is documented: on rate-limited hosts, dropped witnesses degrade health with an actionable reason.
- [x] After acquiring the state lock, startup removes orphaned sady_-prefixed managed rules from previous sessions, and a test covers crash-stranded cleanup without touching operator rules.

## Summary of Changes

Audit delivery witnesses run at attachment and once per 15 minutes while healthy. Counter/rule checks retain the normal health cadence. Status reports witness timestamp, age and maximum age; docs explain the delivery-staleness window and roughly 96 periodic USER records per day. Failed witnesses report the rate limit and actionable auditctl/status/filter checks, produce a sticky gap and do not trigger five-second write retries.

Manage-mode startup acquires a host-wide nonblocking flock at /run/sady-audit.lock before probing/sweeping/installing rules, after the daemon's state lock. This extra lock protects concurrent managers using different state directories. The root-owned, single-link, regular mode-0600 lock file is checked through a trusted directory and is never unlinked. The session retains exclusivity through failed rollback and releases it after successful cleanup or process exit. Observe mode never locks or mutates.

The startup sweep removes only exact supported sady rule templates with generated sady_ plus 20-lowercase-hex session keys. It preserves operator prefixes and modified lookalikes, verifies the remaining ordered rule fingerprint, and refuses attachment on failure. Documentation reserves that combined key/template format and requires all managers to share the host /run mount; operator auditctl writes remain outside this advisory lock.

Regression tests cover 179 quiet five-second health ticks, due refresh, expired/rate-limited delivery, sticky failure, full/partial crash-stranded installs, operator preservation, sweep failure/retry, second-manager exclusion, retained rollback locks and native flock/file-trust checks. Passed go test ./..., go test -race ./internal/daemon/sensor/audit -count=1, go vet ./... and git diff --check. Privileged live auditd cadence/rate-limit and kill/restart rule checks remain tracked in sady-pgiq.
