---
# sady-4zg8
title: Package daemon service and operator controls
status: todo
type: task
priority: normal
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-09-29T14:56:08Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
    - sady-0753
    - sady-rht2
    - sady-4cm5
---

Package the existing sady executable as a service using sady daemon, and add operator subcommands for status, coverage, reprobe, incident reset and unfreeze. Keep the root-owned service binary unwritable by workload users; verify mixed old-daemon/new-CLI socket versions. Document privileges, socket ownership, collector setup, spool limits and out-of-band recovery.

## Acceptance
- [ ] Service starts, stops and restarts without losing bound live targets.
- [ ] Read-only status is available to authorized users; reset and unfreeze require stronger authorization.
- [ ] Operator runbook explains frozen-target recovery and collector deadman configuration.
- [ ] The daemon reports rootless limitations and source health at startup and at runtime.
