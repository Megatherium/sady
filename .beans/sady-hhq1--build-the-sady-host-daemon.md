---
# sady-hhq1
title: Build the sady host daemon
status: todo
type: epic
priority: high
created_at: 2026-09-29T14:49:49Z
updated_at: 2026-09-29T14:56:08Z
---

Implement the host daemon described in docs/daemon.md: register and reconcile Podman agent containers, observe host boundary signals, report coverage and loss, ship evidence remotely, and optionally interdict with verified target identity. The child beans define delivery slices and dependencies. Complete only when the documented acceptance criteria and rootless/rootful coverage matrix are met.

## Architecture decision
Ship one sady executable with run, verify, daemon and operator subcommands. The daemon is a separate privileged OS process reached through a versioned Unix socket. See docs/daemon.md section 7 for component boundaries, state flow and limits.

## Delivery order
1. Control protocol, immutable Podman binding, persistence, snapshot refactor and source coverage.
2. Process attribution, event rules, durable collector and host signal adapters.
3. Opt-in verified interdiction, service controls and rootful/rootless integration evidence.

## Completion criteria
- All child beans are completed with their acceptance checks met.
- Unsupported host mechanisms are reported as coverage gaps, not passing tests.
- Automatic action is limited to allowlisted critical findings with verified identity, and remaining escaped tasks are reported as uncertainty.
