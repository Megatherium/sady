---
# sady-4f5k
title: Observe target egress and optionally manage host rules
status: todo
type: task
priority: normal
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-09-29T14:53:52Z
parent: sady-hhq1
blocked_by:
    - sady-uicy
    - sady-zdt1
    - sady-tm2t
---

Implement target-scoped egress telemetry and separately opt-in nftables policy management. Distinguish denied attempts logged by a verified firewall rule from conntrack flow context; probe rootless pasta/slirp4netns attribution.

## Acceptance
- [ ] Report whether network attribution and host rule enforcement actually work per target.
- [ ] Never claim allowed_egress is enforced from spec intent alone.
- [ ] Install and roll back only owned rules in manage mode, preserving operator policy.
- [ ] Test host/LAN/metadata destinations, rootless mode and source loss.
