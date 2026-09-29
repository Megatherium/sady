---
# sady-rht2
title: Build durable collector outbox and remote deadman
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-09-29T14:53:51Z
parent: sady-hhq1
blocked_by:
    - sady-0753
    - sady-zdt1
---

Implement sequenced, checksummed local outbox delivery to an authenticated collector with acknowledgement, replay, bounded spool, source-health heartbeat and collector-side expiry contract.

## Acceptance
- [ ] Fsync action and identity evidence before side effects; replay unacknowledged records in order.
- [ ] A collector can deduplicate by host, boot and sequence and alert on missed heartbeats.
- [ ] Report backlog, full spool, dropped events and remote delivery gaps.
- [ ] Test outage, restart, duplicate acknowledgement and recovery without hiding evidence loss.
