---
# sady-1l6e
title: Evaluate snapshot and event rules with incident evidence
status: todo
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-29T14:53:11Z
parent: sady-hhq1
blocked_by:
    - sady-7p09
    - sady-zdt1
    - sady-tm2t
---

Implement an event reducer separate from verify.Input. Join attributed observations with snapshot findings, evaluate bounded ordered sequences, deduplicate source records, and produce incident candidates with stable rule IDs and evidence.

## Acceptance
- [ ] Distinguish attempted, denied and successful operations and resolved host objects.
- [ ] Confirmed host namespace entry and attributable canary access can nominate an incident.
- [ ] Single mount, unshare, setns or denial never nominates automatic action.
- [ ] Unknown identity, lost source coverage and scan gaps are findings, not clean passes or escape proof.
