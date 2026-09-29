---
# sady-uicy
title: Bind launches to immutable Podman container identity
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:10Z
updated_at: 2026-09-29T14:57:08Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
---

Extend the Podman adapter and sady run path with pre-launch prepare, per-launch labels, immutable container-ID bind and lifecycle reconciliation. Keep the current CLI behavior when the daemon is absent under an explicit local-only policy.

## Acceptance
- [ ] Bind by full ID, store, start time, init PID and labels; never act by reusable name.
- [ ] Detect label/spec/argv mismatches, name reuse and client death without losing a live target.
- [ ] Expose inspect-by-ID, managed-list and lifecycle events behind a narrow engine interface.
- [ ] Record the start-to-bind coverage gap and refuse strict continuous coverage until a tested hook closes it.

## Strict binding and replacement
- [ ] Reject unmanaged raw engine arguments and refuse --replace of a live bound target.
- [ ] If strict bind fails after start, stop and verify exit of that exact new ID, and report the exposure window.
- [ ] Bind and remove by immutable ID, including the CLI --remove path; rootless store endpoints come from operator configuration, not client paths.
