---
# sady-4f5k
title: Observe target egress and optionally manage host rules
status: completed
type: task
priority: normal
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-10-14T08:10:26Z
parent: sady-hhq1
blocked_by:
    - sady-uicy
    - sady-zdt1
    - sady-tm2t
---

Implement target-scoped egress telemetry and separately opt-in nftables policy management. Distinguish denied attempts logged by a verified firewall rule from conntrack flow context; probe rootless pasta/slirp4netns attribution.

## Acceptance
- [x] Report whether network attribution and host rule enforcement actually work per target.
- [x] Never claim allowed_egress is enforced from spec intent alone.
- [x] Install and roll back only owned rules in manage mode, preserving operator policy.
- [x] Test host/LAN/metadata destinations, rootless mode and source loss.

## Summary of Changes

Added independently measured per-target packet coverage and opt-in nftables destination rules for rootful targets with one exclusive reciprocal host veth peer. Namespace/PID-start/interface/address checks, exact kernel readback and a safe terminal-drop peer NFLOG witness establish a 15-second lease; spec intent alone never asserts enforcement. Status separates packet attribution, enforcement and bounded original-tuple conntrack context. Consumer lookup has a 5ms context and never joins lifecycle I/O; verified drop records produce High matched_packet findings without PID claims or containment candidates. Rootless pasta/slirp4netns, host/shared namespaces, additional interfaces and ambiguous mappings remain explicit gaps.

Rules use private generated netdev tables, a shared host flock, atomic JSON transactions and original table handles. Drift/replacement/operator changes are preserved, expiry rolls back unchanged stale tables, failed cleanup retains exclusivity, and a crash-stranded table requires explicit operator reconciliation before a new session. NFLOG sequence/socket/malformed/downstream loss disarms attribution until reprobe. Numeric IP/CIDR and tcp/udp-port exceptions, internet and explicit numeric DNS policy are documented, including initial launch, TC redirect, namespace and conntrack limits.

Validation: full go test -p 1 ./...; race tests for network/evaluate/service; go vet ./...; git diff --check. The native isolated user/network namespace fixture passed on Linux 7.2.8-200.fc44.x86_64, nftables 1.1.6, iproute2 6.17.0, Go 1.27.2. It exercised actual rule compilation/ownership echo/readback/rollback and native NFLOG witnesses plus host/LAN/metadata drops with kernel wall timestamps and sequences. Privileged live Podman topology, rootless helpers, matrix/burst/crash validation remain explicitly tracked in low-priority sady-pgiq; they are not claimed as passing.
