---
# sady-4zg8
title: Package daemon service and operator controls
status: completed
type: task
priority: normal
created_at: 2026-09-29T14:53:52Z
updated_at: 2026-10-14T11:40:13Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
    - sady-0753
    - sady-rht2
    - sady-4cm5
---

Package the existing sady executable as a service using sady daemon, and add operator subcommands for status, coverage, reprobe, incident reset and unfreeze. Keep the root-owned service binary unwritable by workload users; verify mixed old-daemon/new-CLI socket versions. Document privileges, socket ownership, collector setup, spool limits and out-of-band recovery.

## Acceptance
- [x] Service starts, stops and restarts without losing bound live targets.
- [x] Read-only status is available to authorized users; reset and unfreeze require stronger authorization.
- [x] Operator runbook explains frozen-target recovery and collector deadman configuration.
- [x] The daemon reports rootless limitations and source health at startup and at runtime.

## Summary of Changes
- Added the root service unit, staged/live installation layout, root-only observe-only initial policy, and preservation of existing operator configuration on reinstall.
- Added the read-only coverage alias; retained root-only reset/unfreeze/reprobe authorization and verified both mixed protocol-version directions.
- Added authorized per-store trust/limitations to status and startup/runtime source-health transition reporting without timestamp-only log noise.
- Added the operator runbook for root-owned paths, socket groups and Podman stores, host namespaces/privileges, service lifecycle, frozen-target recovery, collector deadman enrollment and disk budgets, and coordinated v2 upgrades.
- Verified bound identity and terminal decision/latch preservation over three Run/control-socket stop/start cycles with deterministic stores/sensors; verified the actual staged executable through two SIGTERM/start cycles with an unavailable rootless store.
- Validation: full serial Go suite, focused race/authorization/lifecycle tests, go vet, systemd-analyze verification against the staged root, install modes and configuration preservation. The first full run failed the existing fork-burst timing test while a build ran concurrently; the serial rerun without that build passed.
- Host systemd activation, real rootful/rootless workloads and privileged sensor/action behavior remain live-matrix work in sady-cwad/sady-pgiq. No live host service was installed or activated here.
