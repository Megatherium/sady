---
# sady-w8rf
title: Decide host user-namespace boundary rule semantics
status: completed
type: task
priority: high
created_at: 2026-09-30T06:53:47Z
updated_at: 2026-09-30T07:09:56Z
parent: sady-hhq1
---

Review of sady-1l6e found that host user-namespace membership is invisible to both rule paths, consistently but silently: the event path namespaceMatch checks mnt/pid/ipc/uts/cgroup/net (internal/daemon/evaluate/events.go), the snapshot CheckHostNamespaceLeak iterates the same set (internal/verify/isolation.go, pre-existing), and the snapshot strong/nomination set excludes user. Consequences today: a verified, attributed setns into the host user namespace yields only the Medium unverified event.operation finding; the snapshot path never checks user-ns membership; only the euid-0 sub-case is caught by boundary.credentials.

The exclusion may be deliberate (userns_mode=host is spec-legal, which would false-positive a blanket rule) or an oversight. Mid-run host-userns entry is a canonical post-exploitation capability step, so the gap needs an explicit decision.

Investigate before deciding: rootless Podman user-namespace mappings (container tasks live in a private userns; host userns membership should be distinguishable), whether harden currently permits userns_mode=host and under which policy, whether CheckHostNamespaceLeak can compare against pid 1's user namespace for tasks whose userns is private, and what a policy-gated rule (mirroring net via disallow_host_network) would false-positive on.

## Acceptance
- [x] Written decision: either a policy-gated user-ns boundary rule (Critical and nomination-eligible unless the spec explicitly allows host user namespaces) or a documented rationale for exclusion in docs/daemon.md where namespace rules are described.
- [x] If a rule is added: event and snapshot paths both cover it, tests prove nomination eligibility for non-opted-in targets and no finding for opted-in ones. (Not applicable: documented exclusion selected.)
- [x] If excluded: the exclusion is documented at all three code sites and in the boundary table.

## Summary of Changes

Decision: exclude initial user-namespace inode equality from boundary nomination. Verified Podman documentation: rootless containers retain mapping even with host mode; rootful engine defaults may legitimately share the initial user namespace. Existing private_namespaces governs PID/IPC/cgroup, non_root_user governs UID, and harden allows host with non_root_user disabled. Neither policy establishes private-userns intent. Verified setns(2): normal userns entry only permits descendants, not private-child to initial ancestor.

Documented the exclusion, its exploit-detection limit, current credential/configuration checks, and prerequisites for a future policy/baseline-gated rule in docs/daemon.md with primary sources. Updated the boundary tables and all three code sites. Regression tests pin event and snapshot exclusion, including omission/host/keep-id configuration cases. No new rule was added; the conditional rule acceptance branch is not applicable.
