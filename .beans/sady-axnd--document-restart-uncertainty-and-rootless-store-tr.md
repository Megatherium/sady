---
# sady-axnd
title: Document restart uncertainty and rootless store trust boundary
status: completed
type: task
priority: low
created_at: 2026-09-29T16:50:08Z
updated_at: 2026-09-29T16:57:11Z
parent: sady-hhq1
---

Review of sady-uicy found three operator-facing facts that exist only in code or were validated only manually:

- A legitimate container restart (changed init PID or start time) permanently parks a bound target in phase uncertain with no rebind path. Honest fail-closed reporting, but operators will hit it with any restart policy; docs/daemon.md should state it and the planned rebind story.
- Bind evidence (CreateCommand, labels, timestamps) comes from the user-owned rootless Podman socket. The store owner can fabricate a monitoring target for their own store; there is no privilege escalation since actions execute in that user's service, but the rootless trust boundary belongs in docs/daemon.md so nobody treats bound status as operator-attested for the store owner themselves.
- CreateCommand comparison is validated against one Podman version via a manual rootless cycle; no CI integration guard exists. Note the risk of format drift across Podman versions and add a guard if the packaging slice adds integration tests.

## Acceptance
- [x] docs/daemon.md documents restart-induced uncertainty and the rootless trust boundary.
- [x] Podman-version drift risk is noted where CreateCommand verification is described.

## Summary of Changes

Documented restart-induced uncertain identity, the user-owned rootless Podman socket trust boundary, and the Podman CreateCommand format drift risk and future integration guard.
