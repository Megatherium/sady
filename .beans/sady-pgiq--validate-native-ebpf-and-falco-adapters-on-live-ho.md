---
# sady-pgiq
title: Validate native eBPF, audit and Falco adapters on live hosts
status: todo
type: task
priority: low
created_at: 2026-09-30T12:47:20Z
updated_at: 2026-10-09T14:47:14Z
parent: sady-hhq1
blocked_by:
    - sady-32z0
    - sady-u9mu
    - sady-esa8
---

Follow up on the privileged and live-feed checks unavailable during sady-32z0 and its review fixes. This is the focused adapter validation slice; sady-cwad remains the broader supported-host/end-to-end validation task.

Use a disposable supported Linux x86_64 host with cgroup v2, readable BTF and usable CAP_BPF/CAP_PERFMON (or CAP_SYS_ADMIN), plus a running supported Falco 0.42–0.45 kernel engine. Record host/kernel/Falco versions, privileges, commands and results.

## Acceptance
- [ ] Run TestNativePrivilegedAttachmentAndSyscallBurst with SADY_TEST_BPF=1; prove all six native attachments pass their independent safe witnesses and 10,000 harmless syscall returns are received without loss.
- [ ] Confirm actual ia32/int80 traffic produces the distinct compat diagnostic, disarms coverage, and cannot be recovered by reprobe while that traffic continues.
- [ ] Exercise repeated healthy probes with attribution and collector delivery enabled: witness fork/exec/exit and private-inode traffic produce no identity findings or remote witness evidence, while genuine target events remain visible.
- [ ] Configure live Falco JSON output with the provided witness rule and metrics.interval: 1s; verify fresh metrics and private-file witness admit the supplemental feed without granting target-action/event-time attribution capabilities.
- [ ] Exercise native loss/degraded handling and Falco counter changes, stale metrics, restart and rotation; verify coverage remains disarmed until the documented recovery procedure succeeds.
- [ ] Publish reproducible results and capability limitations; unavailable mechanisms are recorded as skipped with reasons, never as passing.

## Audit validation added by sady-ntrg

- [ ] Run SADY_TEST_AUDIT=1 TestNativeAuditMulticastWitness on a disposable Linux host with CAP_AUDIT_READ, CAP_AUDIT_CONTROL and CAP_AUDIT_WRITE; verify admission/health and unchanged operator rules/auditd PID.
- [ ] Exercise real seccomp, AppArmor and SELinux records, including permissive/log-only outcomes and compat architectures; prove missing incarnation evidence stays unknown and cannot nominate containment.
- [ ] Explicitly enable audit_manage on that disposable host, verify the four owned native/compat denial rules and real denied syscalls, and confirm unrelated operator rules survive ordinary cleanup, partial installation, lost ACK and rollback failure.
- [ ] Test multicast overflow, audit lost/backlog counters, audit/LSM policy changes, auditd restart, deadline/shutdown behavior and stale owned rules after process crash. Record skipped mechanisms with reasons.

## Audit review validation added by sady-nc1q

- [ ] Confirm steady-state USER witnesses occur once per 15 minutes (plus attachment/reprobe), auditd persistence matches that cadence, and expiry on rate-limited/filtered hosts produces the documented sticky gap and diagnostics.
- [ ] Kill a managing daemon after full and partial rule installation, restart under the state and shared host audit locks, and verify only canonical generated-session rules are swept. Confirm a second manager with a different state directory cannot remove live rules, operator lookalikes survive, and failed rollback retains exclusivity until retry/process exit.
