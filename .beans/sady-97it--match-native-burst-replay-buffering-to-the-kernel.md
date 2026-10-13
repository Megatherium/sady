---
# sady-97it
title: Match native burst replay buffering to the kernel ring
status: completed
type: task
priority: normal
created_at: 2026-10-13T19:11:11Z
updated_at: 2026-10-13T19:18:27Z
parent: sady-hhq1
---

The native attribution burst regression uses a 128-record replay channel (roughly 18 KiB payload), while production has a 4 MiB BPF ring. With the current Go 1.27.2/tool sandbox, a brief decoder scheduling pause can overflow this artificial buffer before source queues show any loss. The test has passed in isolation but overflowed in full-suite runs.

## Acceptance
- [x] Model the production ring's fixed-record capacity, including ring record headers, without enlarging either default 128-entry supervisor queue.
- [x] Retain the 10,000-fork/30,000-record rate, completion deadline, identity/read-amortization assertions and zero-loss/coverage assertions.
- [x] Verify the focused burst test and full suite with the corrected fixture; document that this changes test buffering, not production queue behavior.

## Summary of Changes

Sized the native replay channel to the production 4 MiB ring divided by the fixed 144-byte record plus 8-byte ring header. The source supervisor retains its default 128+128 queues, and the 5,000 unique forks/sec, 30,000 total lifecycle records, completion window, read-amortization, log-volume and zero-loss/readiness assertions are unchanged. Production buffering is unchanged.

The isolated burst regression passed during diagnosis and the corrected regression passes as part of go test -p 1 ./...; vet/diff checks pass. The committed baseline also passed an isolated and full service run, confirming the intermittent scheduler-sensitive fixture behavior rather than a consistent production regression. The original 128-record artificial replay ring overflowed in two full-suite/parallel-work runs with the canary changes. This correction models the actual native ring while still requiring all records to drain on time without source queue loss.
