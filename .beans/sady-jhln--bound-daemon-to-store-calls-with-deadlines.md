---
# sady-jhln
title: Bound daemon-to-store calls with deadlines
status: completed
type: bug
priority: high
created_at: 2026-09-29T20:13:12Z
updated_at: 2026-09-29T20:24:25Z
parent: sady-hhq1
---

Review of sady-0753: every daemon-to-Podman-store call runs without a deadline (exec.CommandContext inherits deadline-less contexts). Startup reconcile uses context.Background() (persistence.go OpenWithInventories), request-path prepare/bind inherit the serve context, and the Run ticker reconciles stores sequentially. A rootless store owner can point their configured endpoint at a socket that accepts and never replies: the podman client hangs indefinitely.

Impact: at startup one wedged store prevents the daemon from ever opening its control socket, so every user's strict launches refuse; on the request path each hung prepare pins one of the 64 Serve semaphore slots forever, so 64 hung prepares stop the daemon serving anyone; in Run one stuck store stalls periodic reconciliation for all stores.

## Acceptance
- [x] Every daemon-to-store inventory call (startup reconcile, prepare, bind, ticker, events reconnect) runs under a bounded context (10-30s).
- [x] A timeout is treated as store-unavailable: targets go uncertain and are retried, exactly like a list error today.
- [x] Startup completes and serves the socket even when a store never responds.
- [x] A test proves a never-responding store cannot block startup or exhaust the connection slots.


## Summary of Changes

- Bound whole daemon inventory operations to ten seconds, including every inspection within a managed list. Earlier caller deadlines apply; control handlers respect their five-second socket budget with time reserved for the response.
- Timeout of a list or bind inspection persists existing store targets as uncertain. A subsequent successful identity check restores monitoring. Reconciliation lock waits also honor deadlines.
- Startup reconciles stores concurrently. Independent per-store periodic workers prevent a stalled endpoint from delaying other stores or compaction.
- Event streams use ten-second leases and reconnect after two seconds. An idle lease expiry alone does not imply store failure; independent inventory checks establish availability.
- Tests cover startup with silent stores, release of all 64 Serve slots after blocked prepare calls, bounded bind/events/lock waits, recovery on retry, independent store workers, and handler contexts.
- A real Podman client against an accepting Unix socket that never replies returned deadline errors for list, inspect and events.
- Validation passed: go test ./..., go vet ./..., and go test -race ./internal/daemon/....
