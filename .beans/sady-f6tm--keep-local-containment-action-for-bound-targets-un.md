---
# sady-f6tm
title: Keep local containment action for bound targets until daemon interdiction exists
status: completed
type: task
priority: high
created_at: 2026-09-29T16:49:57Z
updated_at: 2026-09-29T16:57:09Z
parent: sady-hhq1
---

Review decision on sady-uicy: while the daemon cannot detect breaches or take action (until the verified containment-actions slice), bound targets must keep the local CLI breach action. Today monitor.go skips the local action when bound (the !bound guard), so a spec with monitor.action_on_breach: kill is silently less contained when the daemon is present than when it is absent: findings are reported but nothing acts. The workload spec's own action policy must not be silently downgraded by binding.

## Acceptance
- [x] Local breach action fires for bound targets on threshold breach, same as local-only runs, until the daemon can interdict.
- [x] The bound-action-suppression test is updated to the interim behavior and a test proves a bound target with action_on_breach != log is acted on locally.
- [x] README and docs/daemon.md state the interim policy and that action ownership moves to the daemon when verified interdiction lands.
- [x] Record the same-change action handoff as an acceptance item on sady-4cm5, so bound targets never have two actors.

## Summary of Changes

Restored the spec's local threshold action for bound targets and updated the bound-target regression test. README and daemon docs describe the interim single-actor policy. Added an explicit same-change handoff acceptance item to sady-4cm5.
