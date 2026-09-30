---
# sady-6kfw
title: Share the proc census across per-target poll scans
status: completed
type: task
priority: normal
created_at: 2026-09-30T04:06:22Z
updated_at: 2026-09-30T04:19:11Z
parent: sady-hhq1
---

Review of sady-7p09: every per-target poll scan performs its own full host census (TaskPIDs plus per-task stat and cgroup reads, threads included). N bound targets therefore cost N complete censuses per interval even when they scan the same host in the same scheduler tick, and on hosts approaching the 32768-task census cap a single census can consume most of the 3-second scan budget, leaving scans permanently incomplete and poll coverage unmet. Fail-closed, but self-defeating at exactly the scale where coverage matters, and it keeps 4 workers churning /proc continuously.

## Acceptance
- [x] One census snapshot (identities and cgroups) is taken per scheduler tick and reused by that tick's target scans, with an explicit freshness/invalidation bound so a reused census cannot outlive its validity.
- [x] Per-scan PID-reuse defenses (before/after identity checks, lineage rechecks) still run against the shared snapshot, and the snapshot records when it was taken so staleness is reported.
- [x] Scan cost per interval grows with host size once, not once per target; a scan on a census-cap host either completes or reports exactly why not.
- [x] Existing regression fixtures (PID reuse between and during scans, timeout, incomplete census) still pass.

## Summary of Changes
- Added one immutable, indexed host census per scheduler tick with eligible targets and reserved worker capacity. All dispatched targets share it; idle/busy ticks do no census work.
- Identity/cgroup candidates and child/cgroup path indices are built once. Target scans retain before/after PID, cgroup and lineage rechecks and only visit their candidates.
- Capture has its own three-second context budget and 32 MiB cgroup text bound. Snapshots expire three seconds after capture; entry and completion enforce expiry and status/text reports expose capture times, expiry, timeout, unreadable entries and precise reasons.
- Added a synthetic 32768-task host test verifying two complete target scans use one enumeration and only target-local extra proc reads; scheduler tests verify one capture is shared and busy ticks do not amplify work. Reuse, deadline, unreadable and stale snapshot tests pass.
