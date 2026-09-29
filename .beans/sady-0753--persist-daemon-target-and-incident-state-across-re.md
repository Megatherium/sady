---
# sady-0753
title: Persist daemon target and incident state across restart
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:10Z
updated_at: 2026-09-29T20:08:34Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
    - sady-uicy
---

Implement the single-writer journal and target registry state machine from docs/daemon.md. Persist binding, lifecycle, incident intent and action result before side effects, and reconcile with authorized Podman stores after restart.

## Acceptance
- [x] Recover complete records and detect a torn or corrupt tail without inventing clean state.
- [x] Preserve immutable target identity, pending incidents and operator reset state across restart.
- [x] Expire abandoned prepare records and distinguish unbound from stopped targets.
- [x] Exercise crash points before and after binding and action intent.

## Note from sady-uicy review

The in-memory s.targets map never deletes finalized entries (only the failures list is capped at 1024), so a long-lived daemon accumulates one entry per launch. When persistence lands, finalized targets need pruning or a retention bound, not just a new storage layer.


## Summary of Changes

- Added a single-writer journal with checksummed length headers and payloads, durable transitions before publication, a stable process lock, private state files, torn-tail recovery warnings, and startup refusal on corruption.
- Runtime startup replays prepare, bind attempt, binding failure, target lifecycle, incident intent/result, and operator reset records. Recovered targets require exact store identity, boot, launch and policy evidence, creation command, start time, PID, and cgroup corroboration before monitoring resumes.
- Expired prepares disappear; interrupted binding remains visibly unbound, while verified stopped targets retain their identity. Pending incidents and reset decisions survive restart.
- Finalized targets expire after seven days and are capped at 256. Atomic compaction after another 8 MiB of journal growth preserves live state, in-flight binds, incident history, and bounded binding failures while removing superseded/pruned records.
- Added crash/restart, corruption, compaction, lock, expiry, identity change, incident, reset, and retention tests. Passed go test ./..., go vet ./..., go test -race ./internal/daemon/..., and a real rootless Podman launch followed by daemon SIGKILL/restart and recovery of the same immutable container ID.
- The action executor remains a later epic task; its durable intent/result APIs are ready, and it must persist intent before any side effect.
