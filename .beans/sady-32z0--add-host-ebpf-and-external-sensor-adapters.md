---
# sady-32z0
title: Add host eBPF and external sensor adapters
status: completed
type: task
priority: normal
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-09-30T10:55:14Z
parent: sady-hhq1
blocked_by:
    - sady-zdt1
    - sady-tm2t
    - sady-rsy3
---

Implement a tested host kernel event adapter for target-relevant syscalls, process lifecycle and resolved object evidence, with a documented external Falco/Tetragon output adapter when available. Preserve loss counters and honest coverage limits.

## Acceptance
- [x] Attach and receive a safe test event before declaring active coverage.
- [x] Normalize PID/start time, cgroup and namespace evidence without trusting raw path strings.
- [x] Count ring/perf buffer overflow and disarm rules that lose required fields.
- [x] Verify an external feed's actual schema and health rather than assuming generic gRPC.

## Note from sady-zdt1 review

The source supervisor currently has no observation consumer: with a real adapter emitting, the 128-slot shared queue fills, forwarders block, per-source ingress overflows, and every source degrades to queue-overflow until an operator reprobe. Fail-closed by design, but whichever lands first (this bean or the attribution worker) must add the Next() consumer or an explicit drain policy in the same change.

## Note from sady-tm2t review

The eBPF adapter is the first high-volume producer, and the attribution consumer is currently a serial loop doing roughly a dozen proc reads per observation. Resolve sady-rsy3 (fact caching, burst tolerance, volume-aware logging) before or together with this slice, and include a burst-scale test with the real adapter.

## Summary of Changes

Implemented the embedded Linux x86_64 CO-RE adapter with six required attachments, independently corroborated fresh fork/exec/exit, syscall-return and resolved-inode witnesses before activation and during health checks. Kernel PID/start ticks, actual parent incarnation, active namespace IDs and cgroup object IDs are preserved without raw-path proof. Atomic bounded inode watches prepare the later canary registry; hook entry proves an attempt only.

Bounded the 4 MiB ring, 32,768 pending calls, 1,024 object watches and 128-record/32-task witness window. Kernel/read/ABI/decoder/downstream loss disarms coverage until reprobe. TS_COMPAT detects int 0x80 even from native code segments; ia32/x32 traffic never uses the native syscall table.

Added an optional root-trusted Falco NDJSON file adapter using documented 0.42–0.45 envelope, fields and internal metrics, with a fresh private-file witness, restart/drop/staleness/rotation gates and configuration examples. Filtered alerts retain unknown start ticks and expose no event-time, denial or attribution capability. No generic gRPC or Tetragon adapter is claimed.

The production adapter replay exercises decoding, supervisor queues, attribution and rule proof with 10,000 distinct processes / 30,000 fork-exec-exit records at roughly 15,000 records/sec. Complete lifecycle facts reuse the fixed independent cache without extending its lease; log samples are spaced across the second. This performance gate runs without race instrumentation; baseline burst and adapter concurrency tests run under race instrumentation.

Validation: go test ./..., targeted race checks, go vet ./..., generated ELF ABI and host BTF relocations on Linux 7.2.7, and safe int80 fixture all pass. Live BPF attachment/verifier and 10,000-syscall burst remain opt-in: this session lacks BPF privileges and passwordless sudo. Live Falco was unavailable; schema fixtures are checked against official documentation. These deployment checks remain mandatory runtime gates and are part of the later supported-host validation task. Go 1.25 / Cilium eBPF v0.22 supports this host's newer BTF header; the ELF is checked in so deployment needs no compiler.
