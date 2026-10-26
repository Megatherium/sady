---
# sady-bb3o
title: Preserve live identity checks for paused Podman containers
status: completed
type: bug
priority: high
created_at: 2026-10-15T08:04:29Z
updated_at: 2026-10-15T08:11:09Z
parent: sady-hhq1
---

Live sady-cwad validation on Podman 5.8.7 found paused containers report State.Running=false and State.Paused=true. Reconciliation classified a frozen live target as stopped; identity checks using Running can also skip PID/cgroup checks for a paused process. Treat a paused container as live in the engine projection while preserving Paused, and verify paused restart/readback and identity reuse refusal.

## Summary of Changes

The Podman adapter now projects State.Paused as live Running state while retaining Paused and the raw status, so reconciliation and action identity checks retain PID/cgroup guards for suspended processes. Documented the neutral engine liveness contract. Added regression tests for real paused readback and reconciliation refusal on changed PID/cgroup. The real Podman 5.8.7 foreground test confirms a paused bound target remains monitoring across daemon stop/start and the engine pause remains applied. Full unit suite passed; focused paused regressions passed. Verified action retry/unfreeze on this host still requires the separate delegated-cgroup work in sady-z3ap and is not claimed by this fix.
