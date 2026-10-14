---
# sady-4fhi
title: Complete the internet bogon list and note network scale limits
status: completed
type: task
priority: low
created_at: 2026-10-14T08:17:28Z
updated_at: 2026-10-14T08:31:51Z
parent: sady-hhq1
---

Review of sady-4f5k: the "internet" egress category drops a private/special-purpose prefix list and then accepts all remaining IPv4 (plus 2000::/3 for IPv6), but the exclusion list misses several ranges a strict bogon filter covers: 192.31.196.0/24 (AMRP), 192.52.193.0/24 (DSR), 192.88.99.0/24 (6to4 relay anycast), 2001:10::/28 (ORCHID), 2002::/16 (6to4), and similar RFC-special space. The error direction is permissive-within-internet rather than a containment gap, but operators reading "internet" expect the standard special-purpose set to be excluded.

Also fold in two operational notes found in the same review: expire() shares one two-second budget across all stale-table removals per pass (self-healing next tick; the timeout reason can momentarily misattribute), and Refresh serializes per-target nsenter/nft work behind one gate, so heavily managed hosts will see lease refreshes lag poll intervals within the fifteen-second lease slack.

## Acceptance
- [x] The internet exclusion list covers the current IANA IPv4/IPv6 special-purpose registry (or is generated from it), with a test asserting category membership for the previously missing ranges.
- [x] Expiry removal budgets are per-table or the reason string is accurate under partial completion.
- [x] Documented guidance on refresh serialization versus lease slack for hosts with many managed targets.

## Summary of Changes

Expanded the conservative internet exclusions to cover every entry in the current IANA IPv4/IPv6 special-purpose registries, including globally reachable services and deprecated transition ranges. Checked-in CSV snapshots (fetched 2026-10-14, registry revision 2025-10-09) have a regression asserting full-prefix coverage; separate destination tests cover previously missing ranges, public neighbors and explicit numeric/port overrides. The policy performs no runtime registry downloads.

Expiry now rotates through at most four installed tables per pass, releases the lifecycle gate between removals, uses a separate 100ms gate-wait budget, and starts each table a fresh two-second I/O deadline only after acquiring the gate. Renewed leases are rechecked before deletion, failed removals do not starve later tables, and status preserves table-specific cleanup failures. Uninstalled expired cache entries are pruned immediately. Documented the serialized refresh path, two-second queue-inclusive refresh limit, measured capacity versus the 15-second lease, bounded expiry backlog and operator guidance.

Validation: network unit/race tests, go vet ./..., native isolated nft/NFLOG fixture and full go test -p 1 ./... passed. An existing native fork-burst service test failed once during concurrent builds/race verification; it passed in isolation and in the subsequent full serial suite. No burst implementation or test thresholds were changed.
