---
# sady-u9mu
title: Suppress the kernel adapter's own witness traffic downstream
status: completed
type: task
priority: normal
created_at: 2026-09-30T12:26:22Z
updated_at: 2026-09-30T12:45:08Z
parent: sady-hhq1
---

Review of sady-32z0: every supervisor health tick runs the native adapter's Verify witness (a real /bin/sh child, getpid, and a file open). Only getpid records are suppressed from emission; the witness child's fork/exec/exit observations flow downstream, and because the child lives in the daemon's own cgroup it resolves as unknown: roughly one rate-limited coverage.identity gap finding per 5 seconds, Warn-logged forever, plus about three lifecycle observations per 5 seconds shipped to the remote collector (tens of thousands of self-events per day in durable evidence). The daemon's liveness machinery thus manufactures an endless identity-unknown stream about itself. The log-cadence half is already tracked by sady-zq56; this bean covers the self-attribution and collector-shipping halves.

## Acceptance
- [x] Observations whose independently measured cgroup is the daemon's own (or another explicit self-identity) are filtered or distinctly labeled before rule evaluation and collector shipping, without suppressing genuine host events.
- [x] Steady-state health checks produce no coverage.identity findings and no remote evidence events attributable to the witness.
- [x] A test proves witness traffic stays internal while a real fork in a target cgroup still flows normally.

## Summary of Changes

The native reader retains verified probe records only in its internal snapshot, never emitting them into attribution, rule evaluation or collector delivery. Classification matches the independently measured probe thread and held child by PID/start ticks and cgroup; the private inode also has an exact device/inode match. No broad cgroup or daemon-parent filter is used. Child creation and independent identity measurement hold the classifier lock so early fork/exec records cannot leak before registration. The window uses exactly two measured incarnations; PID reuse, other watched objects, unrelated children and genuine operations remain observable.

Regression coverage exercises start plus three healthy probes, confirms all five witness paths remain available internally with no downstream witness observations, and verifies both target-cgroup forks and unrelated same-cgroup daemon children still pass through the production decoder/filter/emitter. Sparse witness exits remain internal. Unrelated 30,000-record host bursts cannot pollute the liveness window.

Validation: full go test ./..., targeted race checks including sensor/source/service paths, go vet ./..., and git diff --check pass. Live privileged attachment remains unavailable in this session, as documented for sady-32z0.
