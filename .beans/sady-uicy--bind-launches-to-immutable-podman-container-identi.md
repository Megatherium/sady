---
# sady-uicy
title: Bind launches to immutable Podman container identity
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:10Z
updated_at: 2026-09-29T16:32:09Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
---

Extend the Podman adapter and sady run path with pre-launch prepare, per-launch labels, immutable container-ID bind and lifecycle reconciliation. Keep the current CLI behavior when the daemon is absent under an explicit local-only policy.

## Acceptance
- [x] Bind by full ID, store, start time, init PID and labels; never act by reusable name.
- [x] Detect label/spec/argv mismatches, name reuse and client death without losing a live target.
- [x] Expose inspect-by-ID, managed-list and lifecycle events behind a narrow engine interface.
- [x] Record the start-to-bind coverage gap and refuse strict continuous coverage until a tested hook closes it.

## Strict binding and replacement
- [x] Reject unmanaged raw engine arguments and refuse --replace of a live bound target.
- [x] If strict bind fails after start, stop and verify exit of that exact new ID, and report the exposure window.
- [x] Bind and remove by immutable ID, including the CLI --remove path; rootless store endpoints come from operator configuration, not client paths.

## Note from sady-9h43 review

Bind currently checks but never deletes the prepared launch entry (service.go bind), and expired entries are only pruned inside prepare. When binding becomes real, bind must consume the launch (single use) to prevent replay, and expiry pruning must not depend on new prepare calls.

## Summary of Changes

Implemented daemon prepare, single-use expiring launch IDs, per-launch Podman labels, exact full-ID binding and lifecycle reconciliation. The daemon verifies the configured store, start time, init PID, cgroup, labels and recorded argv; status retains binding failures and measured start-to-bind gaps. The run path uses immutable IDs for monitoring, containment and removal, refuses --replace, and stops and verifies the exact ID after strict bind failure. Verified with unit and race tests, go vet, and a real rootless Podman run/remove cycle that finalized the bound target.
