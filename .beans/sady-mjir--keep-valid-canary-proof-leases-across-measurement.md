---
# sady-mjir
title: Keep valid canary proof leases across measurement failures
status: completed
type: task
priority: low
created_at: 2026-10-13T19:25:47Z
updated_at: 2026-10-13T19:49:41Z
parent: sady-hhq1
---

Review of sady-icjo: a not-ready RefreshView trims the target view history to the single failure entry, so a transient measurement failure (mountinfo read error, incarnation blip) retroactively downgrades a genuine critical canary access inside a still-unexpired, previously-valid lease to canary.unverified. Conservative direction, but a failed new measurement does not invalidate an old sound one when the registry objects are unchanged.

## Acceptance
- [x] Proof-invalidating failures (registry or object mutation, watcher loss) clear prior leases as today.
- [x] Pure measurement failures (read errors, incarnation/mount instability) retain prior unexpired leases for proof purposes.
- [x] A test covers a transient refresh failure immediately following a valid lease: proof for an event inside the prior lease survives.

## Summary of Changes

Separated latest measurement status from the bounded history of successful absence leases. Pure measurement errors preserve prior unexpired leases without backdating or renewing them; repeated failures consume no proof-history slots. Status still exposes the latest failed attempt, and proof expires at its original deadline.

Typed integrity failures disarm the session and clear cached membership/leases, as do watcher gaps, rotation and shutdown. A stable positive visibility/proc-alias contradiction clears the affected target's leases. Visibility is classified only after incarnation, namespace, mount-table stability and final integrity rechecks, so a transient/unstable measurement stays a measurement failure.

Tests cover twenty transient failures immediately after a valid lease, unchanged capture/expiry timestamps, expiry, registry rename detection, watcher loss and confirmed visible-view contradiction. Full tests, targeted canary race tests, vet and diff checks pass.
