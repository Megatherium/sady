---
# sady-makb
title: Bound canary Known on the observation consumer path
status: completed
type: task
priority: normal
created_at: 2026-10-13T19:25:47Z
updated_at: 2026-10-13T19:49:41Z
parent: sady-hhq1
---

Review of sady-icjo: Adapter.Known acquires the adapter gate with context.Background() on the serial observation-consumer path, while the gate is held by RefreshView (per target, per poll pass), rotation and Start/Stop, each with up to roughly ten-second contexts. Watched-object observations, exactly the adversarial case of an escape hammering canary opens, serialize behind lifecycle gate holders: the consumer stalls, ingress queues overflow and every source degrades. Fail-closed, but avoidable.

## Acceptance
- [x] Known (and any other consumer-path lookups such as Proof) accept and honor the caller bounded context instead of context.Background().
- [x] The consumer hot path uses the cheap loss-check plus registry lookup; the full per-file re-stat stays on the Health/refresh path.
- [x] A test shows a canary open burst during an in-flight refresh does not stall the consumer beyond its context deadline.

## Summary of Changes

Known and Proof now accept caller contexts, with five-millisecond lookup budgets at both service call sites. Published immutable object/retention indexes replace lifecycle-gate acquisition and per-observation filesystem checks. Known performs atomic loss/generation checks and a map lookup; Proof reads only bounded cached lease history and refuses proof on cache-writer contention instead of waiting. Cancellation/expiry returns no membership or proof.

Watch installation publishes owned objects only after updates succeed. Rotation, shutdown and detected integrity/watcher gaps invalidate cached objects/proofs; an atomic session flag disarms lookups before cache clearing can wait on publication. Full filesystem checks remain in Health and RefreshView. Docs describe the cache and five-second lease limits.

Regression: 10,000 bounded lookup/proof pairs run while a refresh deliberately holds the lifecycle gate; cancellation and a held publication mutex also return promptly. Existing rotation/retention/loss tests still pass with the new index. Validation: go test -p 1 ./..., go test -race ./internal/daemon/sensor/canary -count=1, go vet ./... and git diff --check.
