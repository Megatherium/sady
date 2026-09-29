---
# sady-9h43
title: Implement daemon configuration and control protocol
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:10Z
updated_at: 2026-09-29T14:57:07Z
parent: sady-hhq1
---

Implement daemon config and a versioned, length-limited Unix socket protocol for prepare, bind, status, reprobe, reset and unfreeze. Authenticate SO_PEERCRED, authorize each method and Podman store, and combine host policy with stronger workload requirements.

## Acceptance
- [ ] Parse and validate daemon configuration and strict launch requirements.
- [ ] Reject oversized, malformed, unknown-version and unauthorized requests.
- [ ] Return explicit coverage and binding errors; strict launches never silently downgrade.
- [ ] Add socket and policy authorization tests, including cross-user access.

## Versioning
- [ ] Negotiate or reject protocol versions explicitly when a newly installed CLI speaks to an older running daemon.

## Single-binary bootstrap
- [ ] Add the sady daemon entry point and socket-serving skeleton in the existing executable; package installation remains a later bean.
- [ ] Keep daemon-only privileged setup out of shared package initialization.
