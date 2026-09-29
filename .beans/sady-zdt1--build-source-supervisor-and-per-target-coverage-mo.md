---
# sady-zdt1
title: Build source supervisor and per-target coverage model
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-29T14:53:11Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
---

Implement source Probe/Start/Health/Stop contracts, normalized observations, bounded event ingress and per-objective coverage. Activate only after a real attach or safe test event; account for queue and sensor losses.

## Acceptance
- [ ] Failed attach, source exit, stale health and dropped events change coverage immediately.
- [ ] A source cannot assert target identity without attribution.
- [ ] Poll and event coverage are recorded separately and strict requirements can refuse launch.
- [ ] Use fake sources to verify overflow, recovery and source disagreement behavior.
