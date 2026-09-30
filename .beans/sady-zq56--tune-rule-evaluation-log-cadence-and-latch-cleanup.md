---
# sady-zq56
title: Tune rule evaluation log cadence and latch cleanup
status: completed
type: task
priority: low
created_at: 2026-09-30T06:53:47Z
updated_at: 2026-09-30T07:09:56Z
parent: sady-hhq1
---

Operational polish from the sady-1l6e review; none affect nomination correctness.

- refreshRuleCoverage runs every 5 seconds and publishEvaluation logs each gap finding at Warn: with no event adapters in the catalog today, every bound target emits a coverage.source warning forever, plus monotonically inflating findings counters. Emit rule findings on state transition (or at a much lower cadence) while keeping live gaps in status.
- candidateLatches are only cleared by operator reset; they are never deleted on target_delete or finalized-target pruning, so two entries leak per historical target, unbounded over daemon lifetime (same class as the finalized-target retention issue fixed in the persistence slice).
- hostNamespaces is read once at daemon startup from pid 1; a partial read (some namespace IDs missing) silently disables those namespace comparisons in the event path, and the reference never refreshes. Emit a coverage gap for an incomplete host reference and refresh it periodically.

## Acceptance
- [x] Coverage-gap findings are logged on transition rather than every tick; steady-state gaps remain visible in status.
- [x] candidateLatches are pruned with target deletion and finalized-target retention.
- [x] An incomplete or stale host namespace reference is surfaced as a coverage gap and refreshed.

## Summary of Changes

Gap state now tracks onset/latest observation/reason separately from bounded finding history. Emit a warning finding only when a gap first becomes active; verified recovery clears it, and relapse emits again. Status exposes active_gaps while degraded-observation counters continue to count observations.

Centralized durable target deletion cleanup, removing correlation state and all target rule latches. Replay reconstructs latches only for retained matching target incarnations, including after compaction; historical incident evidence is preserved.

Refresh the immutable PID 1 namespace reference every five seconds. Require all six compared IDs and capture/expiry timestamps, with fifteen-second expiry. Partial, failed or stale references surface coverage.host_namespace_reference and disarm event namespace nomination. Candidate evidence includes reference times. Replacement is synchronized and does not mutate retained proofs.

Validation: full go test ./..., go vet ./..., race checks for evaluate/service/verify. Added transition/live-status/log-count, reference completeness/expiry/recovery/concurrent-refresh, deletion/retention/replay/compaction regressions. Existing sustained attribution burst regression passes.
