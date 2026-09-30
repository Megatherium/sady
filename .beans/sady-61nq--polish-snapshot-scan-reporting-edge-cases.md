---
# sady-61nq
title: Polish snapshot scan reporting edge cases
status: completed
type: task
priority: low
created_at: 2026-09-30T04:06:34Z
updated_at: 2026-09-30T04:19:12Z
parent: sady-hhq1
---

Nits from the sady-7p09 review; all fail-closed today, worth tidying when the area is next touched.

- boundary.uid_mapping fires High per offending task per pass: a workload that legitimately calls unshare -U produces one High finding per task per scan. With monitor.action_severity high plus an action, an operator kills a merely-odd workload. Consider one aggregated finding per scan or documenting the interaction.
- Record's PID-reuse guard (internal/verify/record.go:117) overwrites the scan reason with "possible PID reuse" when an incarnation-mismatched record returns an empty init; the incarnation reason is more accurate.
- The lineage cursor walks in internal/verify/prober.go (around lines 257 and 323) follow raw PPIDs with no hop limit; termination currently rests on the recheck plus kernel pid exclusivity. A defensive hop bound makes the termination argument local.
- hostproc Credentials checks v < 0 before the Atoi error; harmless but reads oddly.

## Acceptance
- [x] UID-mapping findings are aggregated (or the action-severity interaction is documented where the check is described).
- [x] Incarnation-mismatched records report the incarnation reason rather than PID reuse.
- [x] Lineage walks carry a hop limit.
- [x] Credential parsing checks errors before value bounds.

## Summary of Changes
- Aggregated High UID mapping drift into one per-scan finding with task count and at most eight PID/start-time samples; documented legitimate nested namespaces and the configured High action-threshold interaction.
- Preserved explicit incarnation mismatch and missing/stale census reasons instead of replacing empty init evidence with a PID reuse diagnosis.
- Added a census-sized hop bound to both lineage validations and a cyclic-parent regression.
- Credential parsing now handles conversion errors before checking negative values.
- Validation for both review tasks: go test ./..., go vet ./..., targeted race tests and git diff --check.
