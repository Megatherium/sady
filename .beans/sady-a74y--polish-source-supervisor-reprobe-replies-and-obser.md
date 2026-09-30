---
# sady-a74y
title: Polish source supervisor reprobe replies and observation bounds
status: todo
type: task
priority: low
created_at: 2026-09-29T20:56:02Z
updated_at: 2026-09-29T20:56:02Z
parent: sady-hhq1
---

Minor findings from the sady-zdt1 review; none block the current all-unavailable catalog.

- Operator reprobe can exceed the 5-second protocol deadline (per-source stop/probe/attach run sequentially in the lifecycle worker, each bounded by the 10-second call timeout): the operator gets a transport error while the refresh continues server-side. Bound the Reprobe wait to the reply deadline or document eventual completion in status.
- A failed health call stores the zero-value CheckedAt into LastCheck, discarding the last known check timestamp (conservative but lossy).
- Observations have per-field size caps but no total-bytes cap: worst case is roughly 140 KB per observation (32 payload fields x 4 KB plus paths), so the 128-deep queues hold a theoretical ~18 MB per source. Add a summed payload bound or document the budget.

## Acceptance
- [ ] Reprobe either replies within the connection deadline or the delayed outcome is visible to the operator.
- [ ] Health errors no longer erase the last known check time.
- [ ] Total observation size is bounded (or the memory budget is documented).
