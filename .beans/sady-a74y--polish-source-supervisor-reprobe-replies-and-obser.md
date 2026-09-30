---
# sady-a74y
title: Polish source supervisor reprobe replies and observation bounds
status: completed
type: task
priority: low
created_at: 2026-09-29T20:56:02Z
updated_at: 2026-09-30T09:20:27Z
parent: sady-hhq1
---

Minor findings from the sady-zdt1 review; none block the current all-unavailable catalog.

- Operator reprobe can exceed the 5-second protocol deadline (per-source stop/probe/attach run sequentially in the lifecycle worker, each bounded by the 10-second call timeout): the operator gets a transport error while the refresh continues server-side. Bound the Reprobe wait to the reply deadline or document eventual completion in status.
- A failed health call stores the zero-value CheckedAt into LastCheck, discarding the last known check timestamp (conservative but lossy).
- Observations have per-field size caps but no total-bytes cap: worst case is roughly 140 KB per observation (32 payload fields x 4 KB plus paths), so the 128-deep queues hold a theoretical ~18 MB per source. Add a summed payload bound or document the budget.

## Acceptance
- [x] Reprobe either replies within the connection deadline or the delayed outcome is visible to the operator.
- [x] Health errors no longer erase the last known check time.
- [x] Total observation size is bounded (or the memory budget is documented).

## Summary of Changes
- Operator reprobe waits at most four seconds or the shorter request context, returning source_reprobe_pending with current status when lifecycle work continues. Per-source status exposes the latest accepted refresh's queued/running/completed/failed outcome and request/start/completion timestamps and error. Snapshots copy progress, one queued request per source bounds concurrent retries, and shutdown gives queued work a failed terminal outcome.
- Failed or invalid health calls disarm coverage without replacing the last valid LastCheck timestamp. Subsequent successful fresh checks can advance it again; failed samples cannot roll sensor-loss counters backward.
- Added a 16 KiB summed evidence-string cap covering kind/result, native event ID, raw path, payload keys/values and namespace keys. Per-field/map-entry caps remain; oversized admission counts explicit rejection/loss and disarms coverage before cloning/queueing.
- Documented reprobe reply and eventual status behavior, health timestamp semantics, and queue memory budget: 2 MiB logical evidence strings per default 128-entry queue, 66 MiB across 32 sources and the shared downstream queue, plus bounded fixed/provenance/map overhead.
- Tests cover a slow operator refresh replying before the socket deadline and eventually completing, timeout and failed progress, immutable status copies, bounded queued retries and shutdown outcomes, zero-value health timeouts and recovery, and aggregate evidence-byte boundaries with loss/coverage consequences.
- Verification passed: go test ./...; go test -race ./internal/daemon/source ./internal/daemon/service; go vet ./...; git diff --check. The existing 10,000-observation attribution burst regression still passes.


## Review nits
Verified the shutdown enqueue guard already shares e.mu with setting lifecycleStopped; a deterministic blocked-Stop test now covers that exact window and confirms no request or queued status is admitted. ReprobeWaitError now consistently wraps both pre-queue and post-queue context expiry/cancellation, preserves the context cause for errors.Is, and reports Pending only when work was accepted. The pending sentinel and operator response retain their existing meaning.
