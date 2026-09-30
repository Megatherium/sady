---
# sady-esa8
title: Clarify compat-ABI coverage loss and adapter polish
status: completed
type: task
priority: low
created_at: 2026-09-30T12:26:22Z
updated_at: 2026-09-30T12:45:09Z
parent: sady-hhq1
---

Polish findings from the sady-32z0 review.

- The eBPF program counts every ia32/x32/int-0x80 syscall entry host-wide as loss(3), so one resident 32-bit process makes the loss counter climb forever and health reports "kernel event loss or missing evidence; operator reprobe required" although reprobe cannot help while compat traffic exists. Fail-closed is correct; the reporting conflates unsupported-ABI traffic with evidence loss. Add a distinct counter/reason (for example: host compat ABI traffic present; native syscall rules unsupported for those syscalls) and document the operational consequence for mixed-ABI hosts.
- The checked-in native_bpfel.o has no drift check against events.bpf.c; add a regeneration-compare step (or at minimum a documented regeneration command and version pin) so silent divergence is caught.
- Falco FreshFor is 10 seconds and is comfortable only with the example's 1s metrics interval; Falco's default 10s interval would flap at the boundary. Document the required metrics interval where the adapter is described.

## Acceptance
- [x] Compat-ABI degradation is reported distinctly and documented; operators can distinguish it from ring/evidence loss without a reprobe loop.
- [x] The checked-in ELF is verified against its source or regenerated deterministically.
- [x] The Falco metrics-interval requirement is documented.

## Summary of Changes

Separated native compat counters from ring/read/pending evidence counters while preserving fail-closed aggregate loss accounting. Immediate source.loss diagnostics and health status identify ia32/x32/int80 traffic, retain combined evidence-loss reasons, and explain that reprobe cannot recover while compat traffic continues. A known gap is reported from counters without running another futile witness; supervisor gap handling preserves specific unhealthy diagnostics. Counter resets never clear the compat cause. The bounded loss_reason observation field is diagnostic only.

Added TestNativeELFMatchesSource: clang 23.1.2 and the go.mod-pinned bpf2go regenerate ELF and Go bindings into a temporary directory for byte-for-byte comparison. Reading the C source in the test process also makes go test's result cache track source edits. The required build gate is SADY_TEST_BPF_GENERATION=1 go test ./internal/daemon/sensor/kernel -run TestNativeELFMatchesSource -count=1; missing/wrong compiler fails that gate. Ordinary tests run the comparison when the pinned compiler is installed.

Documented the required Falco metrics.interval: 1s beside the adapter and in the example. Upstream 0.42/0.45 versioned configurations actually default to 1h, rather than the review note's 10s; 10s would still flap at Sady's ten-second expiry boundary. Both defaults and boundary behavior are explained with a versioned upstream reference.

Validation: full tests, targeted race checks, vet, and diff checks pass. The required regeneration gate passes and confirms both checked-in artifacts match source. Tests cover immediate compat notification, persistent status diagnostics, combined evidence loss, and counter reset.
