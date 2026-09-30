---
# sady-7p09
title: Refactor snapshot checks for per-target all-task polling
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-30T04:01:10Z
parent: sady-hhq1
blocked_by:
    - sady-uicy
---

Separate monitor launch/action from reusable verification. Move mount baseline ownership out of stateful verify.Verifier into a per-target record with capture time and trust level. Scan all attributable tasks by host PID plus start time while preserving sady verify behavior.

## Acceptance
- [x] No verifier baseline leaks between targets and no post-start baseline claims pre-start safety.
- [x] Report each scan's task count, unreadable tasks, timeout and last success.
- [x] Detect a child in a host namespace, host UID mapping drift and PID reuse.
- [x] Preserve one local breach actor for bound and local-only runs until sady-4cm5 transfers bound ownership to verified daemon interdiction in the same change (per sady-f6tm and the user decision).

## Action ownership sequencing
Per sady-f6tm and the user decision, bound and local-only monitors retain their local breach action until sady-4cm5 enables verified daemon interdiction. That change must remove the bound local action in the same delivery. This refactor must preserve the existing single local actor.

## Summary of Changes
- Removed mutable target baselines from Verifier; pure Evaluate checks and per-incarnation Record state are shared by the monitor and daemon. Mount/UID captures carry post_start_observation trust and time, with defensive copies.
- Added bounded proc census including threads, exact cgroup/subtree checks and verified live descendant chains. PID/start ticks and cgroup are checked around field reads; reused or unstable task facts are discarded.
- Namespace, credentials, mount drift and UID mapping checks evaluate every observed task. Reports expose scan counts, unreadable/census gaps, duration, timeout, completeness, last success and baseline provenance.
- Added four daemon poll workers with coalesced per-target intervals, live poll source lifecycle, fresh per-target poll coverage, and independent event coverage. Polling has no action path; the existing local monitor actor remains until the verified handoff.
- Prepared policies persist with bindings; anchors and baselines persist before publication, survive compaction/restart, and are pruned with finalized targets. Legacy bindings without policy report polling unavailable.
- Regression fixtures cover child/thread host namespace membership, UID map drift, isolated baseline copies, PID reuse between and during scans, unreadable credentials, deadline reporting, baseline recovery, journal failure, slow target independence and store-timeout uncertainty.
- Validation: go test ./..., go vet ./..., targeted race tests for verify, monitor, hostproc and daemon packages; git diff --check. Proc cancellation is cooperative between bounded kernel reads; event history, reparented escaped tasks and migrated thread lineage remain the process attribution task.
