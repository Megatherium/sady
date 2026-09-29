---
# sady-18p4
title: Surface daemon storage health in status output
status: completed
type: task
priority: normal
created_at: 2026-09-29T20:13:12Z
updated_at: 2026-09-29T20:24:26Z
parent: sady-hhq1
---

Review of sady-0753: after one journal Append failure the writer latches faulted and every state-changing request returns storage_unavailable forever, but status has no storage-fault field, so an operator polling status sees nothing persistent. Meanwhile RecoveryWarning, once set for a torn tail, never clears, so an old warning reads identically to a fresh one.

Also fold in two small operator-visible nits found in the same review:
- reset on a bound target with no matching incidents falls through to the target_unbound error ("no verified target is bound"), which is misleading.
- The state-dir permission check only rejects group/other write bits (0755 passes although MkdirAll creates 0700); journal files are strictly 0600 so contents stay protected, but either tighten the check or document why 0755 is accepted.

## Acceptance
- [x] Status reports journal health (ok, faulted with error summary, torn-tail warning with boot/time context) and the warning clears or is timestamped.
- [x] reset with a bound target and zero incidents returns a distinct explicit response instead of target_unbound.
- [x] State-dir permission expectations are enforced or documented.


## Summary of Changes

- Status now exposes journal.state (ok/faulted; disabled only for in-memory services) and the persistent writer error summary.
- Torn-tail warnings include the host boot ID and UTC recovery timestamp under journal.recovery. They remain visible for that daemon run and clear on the next clean startup.
- Reset of a known target with no incidents returns reset_incidents: 0 and an explicit no-incidents message. Unknown targets have a distinct target_unknown response.
- State directories must be owned by the daemon user and deny all group/other permissions, normally 0700. Existing broad permissions are rejected and the expectation is documented.
- Tests cover latched journal write failures, operator status during storage failures, warning context and clearing, zero-incident reset, unknown reset targets, and rejection of 0755/0750/0770 state directories.
- Validation passed: go test ./..., go vet ./..., and go test -race ./internal/daemon/....
