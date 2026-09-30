---
# sady-rht2
title: Build durable collector outbox and remote deadman
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-09-30T08:25:47Z
parent: sady-hhq1
blocked_by:
    - sady-0753
    - sady-zdt1
---

Implement sequenced, checksummed local outbox delivery to an authenticated collector with acknowledgement, replay, bounded spool, source-health heartbeat and collector-side expiry contract.

## Acceptance
- [x] Fsync action and identity evidence before side effects; replay unacknowledged records in order.
- [x] A collector can deduplicate by host, boot and sequence and alert on missed heartbeats.
- [x] Report backlog, full spool, dropped events and remote delivery gaps.
- [x] Test outage, restart, duplicate acknowledgement and recovery without hiding evidence loss.

## Summary of Changes
- Added private checksummed data/cursor journals with stable installation identity, boot-preserving ordered replay, reserved monotonic sequences, fsynced ACK cursors and amortized compaction. The physical journal budget reserves atomic replacement space; pending records and ordinary admission are also bounded.
- Registry evidence remains the authoritative fsync gate. Identity, incident and action records are synchronously spooled before publication; full/faulted remote storage leaves local evidence intact and reports losses. Ordinary snapshots/findings/operation evidence batches every 250 ms with at most 128 records or 4 MiB unsynced, independently of network and disk writer admission. Routine matched lifecycle events use heartbeat identity counters.
- HTTPS sender validates TLS, private bearer credentials, exact receipt/deadman ACKs and five-second complete-call deadlines, rejects redirects, and replays after outages. Health requires a fresh ACK plus healthy local storage and acknowledged loss metadata; coverage immediately degrades on expiry/full/fault/new loss.
- Added independently hosted durable Receiver, host-bound authorization, evidence-digest deduplication, persistent pre-connection enrollment deadlines and transition-based Watch alerts. Duplicate or backlogged stale heartbeats cannot renew a lease. Independent HTTPS hosting, alert dispatch and remote retention remain collector operator responsibilities; no standalone collector CLI or containment executor was added.
- Status and heartbeats expose source/journal/identity health, backlog, full spool, exact drops, possible-loss epochs and ACK/expiry state. Unclean/torn recovery and transient failed batches cannot silently clear evidence loss. Oversized health reports retain a deadman heartbeat with an explicit omission and loss count.
- Documented configuration, wire/expiry contract, queue crash bounds, disk accounting, recovery and independent deployment responsibilities; updated examples.
- Verification: go test ./...; go test -race ./internal/daemon/collector ./internal/daemon/service ./internal/daemon/store ./internal/daemon/config; go vet ./...; git diff --check. Tests cover authenticated outage/restart, receiver restart and lost-ACK duplicates, sequence/boot reuse, invalid ACK/auth/redirect/deadline responses, stale replay, never-connected remote expiry, full spool with local action evidence intact, queue isolation, transient storage failure and bounded loss recovery.


## Review follow-up
sady-dt6x bounds the receiver's own journal and seen history with per-host/global receipt count and byte windows plus latest host snapshots. Operator retention responsibility now refers to independent long-term audit archival; internal receiver state is bounded by the implementation.
