---
# sady-z3ap
title: Validate delegated Podman init cgroups for containment
status: todo
type: task
priority: high
created_at: 2026-10-15T08:07:19Z
updated_at: 2026-10-15T08:07:19Z
parent: sady-hhq1
---

Live sady-cwad validation on Fedora 44 / Podman 5.8.7 / crun 1.28 found State.CgroupPath points at the libpod scope while host /proc/<init>/cgroup places init in its /container child (plus a net_cls v1 membership). The existing exact-cgroup action guard safely refuses freeze readback/unfreeze. Decide and implement independently measured engine-scope versus init-leaf anchoring for this topology, preserving host/daemon exclusion, canonical paths, PID/start-time checks, cgroup migration refusal and full-ID-only commands. Do not fix this by accepting arbitrary ancestors or weakening action identity checks. Add unit and live rootful/rootless regression coverage; until then record verified containment on this topology as skipped/unsupported, and retain the out-of-band full-ID recovery procedure.
