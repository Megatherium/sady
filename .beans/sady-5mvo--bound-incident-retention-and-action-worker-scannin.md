---
# sady-5mvo
title: Bound incident retention and action worker scanning
status: completed
type: task
priority: low
created_at: 2026-10-14T09:09:41Z
updated_at: 2026-10-14T09:23:54Z
parent: sady-hhq1
---

Review of sady-4cm5: incidents and candidate latches for finalized or deleted targets are retained indefinitely (deleteTargetLocked prunes targets, polls and rules state but not incidents or latches); runActions re-scans the full incident map per store every second under the registry lock; and hasActionLocked scans all incidents per target per status render. Long-lived daemons with many historical targets grow these without bound and pay rising O(incidents) costs per tick and per status call. Same retention class the persistence slice fixed for targets and latches earlier.

## Acceptance
- [x] Incidents (and their latches) for finalized or deleted targets expire under a documented retention bound that preserves recent action history and operator reset state, and are pruned from journal snapshots like other state.
- [x] The action worker consumes a bounded pending set instead of scanning every incident per tick.
- [x] Untrusted/target-latch status lookup is indexed rather than a full incident scan per render.
- [x] Tests cover retention expiry without losing active decisions or reset semantics.
## Summary of Changes

Added durable incident deletion and seven-day/256-record historical retention for finalized/deleted identities, anchored to the latest incident update/finalization/deletion without restarting expiry when finalized targets are pruned. Pending decisions (including legacy/manual intents) and non-finalized targets' decisions/reset guards are preserved. New incident admission stops at 1,024 records and executable pending admission at 256; results and resets remain writable. Recovery preserves the journal and refuses an oversized protected legacy state rather than evicting active decisions.

Centralized incident publication maintains target membership, per-store executable pending indexes and action/rule latches after fsync. Workers sort only their bounded pending set, untrusted/action-latch lookup is constant-time, and reset/unfreeze/deletion consult the target index. Replay rebuilds indexes; snapshots omit pruned incidents and stable retirement clocks survive restart.

Full serial Go suite, focused service retention/action/candidate race checks and go vet pass. Regression checks cover age/count expiry, preserved pending/live/reset state, durable deletion before compaction, compaction/restart clocks and indexes, admission limits, updates at capacity, reset replay suppression, failed deletion persistence, and protected-state overflow recovery. Retention limits, clock assumptions and operator behavior are documented in docs/daemon.md.
