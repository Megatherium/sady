---
# sady-dt6x
title: Bound the collector receiver journal and dedup history
status: completed
type: task
priority: normal
created_at: 2026-09-30T08:04:53Z
updated_at: 2026-09-30T08:25:47Z
parent: sady-hhq1
---

Review of sady-rht2: the Receiver appends one fsynced receipt journal record and one seen-map entry (host+boot+seq -> digest) for every accepted event, with no compaction, retention or pruning. Per-host heartbeats alone grow the journal until the collector disk fills; accept then fails, every connected host's remote delivery degrades, and senders retry into 503s, making the collector a single disk-exhaustion point for fleet delivery health. The docs defer "remote retention" to the operator, but the journal is the receiver's own internal state.

Deduplication only needs to cover the ACK-loss window: sender retries run at roughly one second, and stale replay after long outages is already rejected by the per-host sequence check in HostState rather than by the full seen history.

## Acceptance
- [x] The receiver journal compacts to the latest per-host state plus a bounded recent receipt window; the seen map is pruned to the same window.
- [x] A documented retention policy bounds disk usage per host and overall; disk-full still fails closed per request.
- [x] Tests cover compaction across restart, duplicate retries within the retained window, and rejection of stale/replayed evidence after pruning.
- [x] While touching the receiver, note the mutex-across-fsync serialization ceiling and the heartbeat clock-skew assumption (NTP, bounded offset) in the expiry-contract docs.

## Summary of Changes
- Receiver now retains at most 64 full receipts/4 MiB per host and 4,096 receipts/32 MiB overall, evicting oldest entries and pruning seen with the same count/byte window.
- Latest state for each of at most 4,096 hosts preserves sequence, heartbeat deadline and historical loss counters plus the latest accepted boot/sequence/digest. This bounded digest supports a one-head-at-a-time sender's lost ACK even when fleet traffic evicts that host's full receipt; pruned older sequences and changed evidence still fail closed.
- Atomic compaction retains recent receipts followed by latest per-host snapshots, preserving newer duplicate loss updates and enrollment deadlines on replay. It runs before another append exceeds 8 MiB growth and at startup, migrating legacy unbounded journals.
- Latest host snapshots are limited to 4 KiB before accepting evidence. Snapshot/active-journal/replacement-peak framed-byte ceilings are 48/56/104 MiB, excluding filesystem metadata/lock files; existing oversized legacy files require initial migration space. Failed append or compaction returns 503 without publishing or ACKing new state.
- Documented receiver-owned internal retention, per-host/global budgets, intentional full-evidence aging and independent long-term archival, the mutex across fsync/compaction throughput ceiling, and NTP/bounded one-second clock-offset assumptions.
- Tests cover per-host/global count and byte eviction, automatic compaction and restart, retained and current-head duplicate retries, digest mismatch and stale/different-boot rejection, enrollment/loss/deadline preservation, legacy migration, replacement/append failures, input/snapshot bounds and the heartbeat clock-skew boundary.
- Verification passed: go test ./...; go test -race ./internal/daemon/collector; go vet ./...; git diff --check.
