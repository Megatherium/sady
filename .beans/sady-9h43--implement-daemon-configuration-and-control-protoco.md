---
# sady-9h43
title: Implement daemon configuration and control protocol
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:10Z
updated_at: 2026-09-29T15:27:41Z
parent: sady-hhq1
---

Implement daemon config and a versioned, length-limited Unix socket protocol for prepare, bind, status, reprobe, reset and unfreeze. Authenticate SO_PEERCRED, authorize each method and Podman store, and combine host policy with stronger workload requirements.

## Acceptance
- [x] Parse and validate daemon configuration and strict launch requirements.
- [x] Reject oversized, malformed, unknown-version and unauthorized requests.
- [x] Return explicit coverage and binding errors; strict launches never silently downgrade.
- [x] Add socket and policy authorization tests, including cross-user access.

## Versioning
- [x] Negotiate or reject protocol versions explicitly when a newly installed CLI speaks to an older running daemon.

## Single-binary bootstrap
- [x] Add the sady daemon entry point and socket-serving skeleton in the existing executable; package installation remains a later bean.
- [x] Keep daemon-only privileged setup out of shared package initialization.

## Summary of Changes

Added validated host daemon configuration and monotonic workload coverage requirements; introduced a length-limited version 1 Unix socket with SO_PEERCRED authorization for every method and configured Podman store. Added the daemon and operator commands to the existing binary, explicit source/binding gap responses, and fail-closed strict run behavior until immutable binding exists. Added socket, cross-user, policy, version, malformed-frame, restart and strict-launch tests; documented the current control-plane limits. Verified with go test ./..., go vet ./..., and race tests for the daemon packages and CLI.
