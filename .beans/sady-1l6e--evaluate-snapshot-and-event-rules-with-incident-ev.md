---
# sady-1l6e
title: Evaluate snapshot and event rules with incident evidence
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-30T06:42:32Z
parent: sady-hhq1
blocked_by:
    - sady-7p09
    - sady-zdt1
    - sady-tm2t
---

Implement an event reducer separate from verify.Input. Join attributed observations with snapshot findings, evaluate bounded ordered sequences, deduplicate source records, and produce incident candidates with stable rule IDs and evidence.

## Acceptance
- [x] Distinguish attempted, denied and successful operations and resolved host objects.
- [x] Confirmed host namespace entry and attributable canary access can nominate an incident.
- [x] Single mount, unshare, setns or denial never nominates automatic action.
- [x] Unknown identity, lost source coverage and scan gaps are findings, not clean passes or escape proof.

## Summary of Changes

Added an I/O-free bounded event/snapshot reducer with stable rule IDs, native/ingress deduplication, ordered denial sequences, snapshot/event context and explicit identity/source/scan/evidence gaps. Independent current task/host namespace proofs and independently resolved host-only canary object proofs gate nominations; payload claims, syscall attempts, denials and lineage alone cannot nominate. The canary service proof remains absent until its trusted registry/adapter task lands.

Connected reduction to the observation consumer, poll reports and idle coverage backstop. Persisted observe-only candidate incidents with full provenance, per-target/rule latches, compaction/restart/reset behavior and summary-only operator status. Existing local action ownership is unchanged; no daemon executor is reachable. Routine lifecycle events without namespace capability bypass rule work to preserve attribution throughput.

Validation: go test ./...; go vet ./...; race checks for evaluate/service/identity/source/verify; three consecutive sustained 10,000-fork burst runs at 5,000 events/s. Added rule-proof/gap/dedup/order/window/bounds and candidate journal/replay/reset/failure/identity tests. Updated README and daemon design documentation.
