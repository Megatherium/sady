---
# sady-du4t
title: Bound daemon reconcile work against store event storms
status: completed
type: task
priority: normal
created_at: 2026-09-29T16:49:58Z
updated_at: 2026-09-29T16:57:10Z
parent: sady-hhq1
---

Review of sady-uicy: every managed-container Podman event triggers a full store reconcile (podman ps plus one inspect subprocess per managed container) on top of the 5 second ticker (service.go observeEvent/ReconcileStore). A user with a restart-looping managed container, or a hostile allowed user churning managed containers, makes the privileged daemon exec Podman continuously: a self-DoS vector, bounded only per store by the single events goroutine.

## Acceptance
- [x] Reconcile work is debounced, queued with a cap, or events are filtered to currently bound IDs so churn cannot amplify into unbounded subprocess execution.
- [x] The periodic ticker remains as a backstop.
- [x] A test or documented invariant shows reconcile subprocess count per interval is bounded under an event burst.

## Summary of Changes

Filtered event work to removal hints for current bound IDs, limited event-driven full store scans to one per five seconds, and queued removal hints for the periodic scan. Serialized scans per store and tested a 3,000-event burst plus periodic drain.
