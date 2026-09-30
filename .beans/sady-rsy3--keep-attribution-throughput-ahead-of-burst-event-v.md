---
# sady-rsy3
title: Keep attribution throughput ahead of burst event volume
status: completed
type: task
priority: high
created_at: 2026-09-30T05:17:23Z
updated_at: 2026-09-30T05:43:21Z
parent: sady-hhq1
---

Review of sady-tm2t: the observation consumer is a single serial loop and every observation performs fresh proc reads (two stat reads, two cgroup reads, seven namespace readlinks, cgroup-object stat and statfs, roughly a dozen syscalls) plus one Info log line with full provenance. The highest-volume producer sady will ever face is the breach scenario itself: a fork bomb in a monitored container emits thousands of process.fork events per second. The consumer falls behind, the 128+128 ingress queues overflow, and every source degrades to queue-overflow, so the coverage meant to witness the breach disarms on breach volume. Fail-closed and visible, but structurally self-defeating; the eBPF adapter slice (sady-32z0) makes this production-real.

Related costs in the same path: recordLocked scans all retained alerts per observation, Alerts() copies the ring per root status call, and every observation logs at Info regardless of volume.

## Acceptance
- [x] Facts for the same (pid, start_ticks) are cached with an explicit freshness bound instead of re-read per observation, or observations are batched so reads amortize; the cache never outlives its validity.
- [x] Attribution keeps up with a sustained synthetic burst (documented events/sec target on commodity hardware) without ingress overflow, or degrades with an explicit measured reason rather than silent queue drops.
- [x] Logging is volume-aware (sampled or rate-limited under burst) without losing the provenance trail for matched findings.
- [x] A burst test proves sources do not disarm solely from consumer slowness once the above holds.


## Summary of Changes

Added a 100 ms fact cache with a live PID/start-time/parent check on every hit, fixed evidence timestamps, raw-field contradiction bypass and fresh reads for new fork children and task/boundary transitions. Parent facts amortize across forks. Facts expiring before graph commit receive one bounded refresh outside the lock. Cache hit/miss counts are visible in status.

Replaced per-event full graph pruning with amortized maintenance and per-event alert scans/shifts with an indexed ring. Bounded detached status summaries preserve ownership. Routine lifecycle logs now sample twenty records per source/session/second and report confidence counts plus source/run/session/ingress sequence ranges; operation/object evidence and migrations remain fully logged. Logging follows attribution and does not gate future finding/evidence consumers.

The synthetic burst regression processes 10,000 distinct forks at 5,000 events/sec over two seconds with default 128+128 queues, independent child reads, a 15 us namespace-read cost and a slow log handler. It verifies zero queue loss, healthy coverage, parent-read amortization and complete detailed/summary accounting. On Ryzen 7 PRO 5850U: about 5,000 events/sec, 21 full parent namespace reads and 40 detailed lifecycle samples. Added expiry/commit, raw contradiction, transition and ring ownership regressions. Full tests, vet and race checks passed. The eBPF adapter remains held and still needs its own burst-scale test.
