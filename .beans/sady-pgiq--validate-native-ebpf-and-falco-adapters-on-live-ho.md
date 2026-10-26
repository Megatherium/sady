---
# sady-pgiq
title: Validate daemon sensor and network adapters on live hosts
status: todo
type: task
priority: low
created_at: 2026-09-30T12:47:20Z
updated_at: 2026-10-15T08:11:09Z
parent: sady-hhq1
blocked_by:
    - sady-32z0
    - sady-u9mu
    - sady-esa8
---

Follow up on the privileged and live-feed checks unavailable during sady-32z0 and its review fixes. This is the focused adapter validation slice; sady-cwad remains the broader supported-host/end-to-end validation task.

Use a disposable supported Linux x86_64 host with cgroup v2, readable BTF and usable CAP_BPF/CAP_PERFMON (or CAP_SYS_ADMIN), plus a running supported Falco 0.42–0.45 kernel engine. Record host/kernel/Falco versions, privileges, commands and results.

## Acceptance
- [ ] Run TestNativePrivilegedAttachmentAndSyscallBurst with SADY_TEST_BPF=1; prove all seven native attachments pass their independent safe witnesses and 10,000 harmless syscall returns are received without loss.
- [ ] Confirm actual ia32/int80 traffic produces the distinct compat diagnostic, disarms coverage, and cannot be recovered by reprobe while that traffic continues.
- [ ] Exercise repeated healthy probes with attribution and collector delivery enabled: witness fork/exec/exit and private-inode traffic produce no identity findings or remote witness evidence, while genuine target events remain visible.
- [ ] Configure live Falco JSON output with the provided witness rule and metrics.interval: 1s; verify fresh metrics and private-file witness admit the supplemental feed without granting target-action/event-time attribution capabilities.
- [ ] Exercise native loss/degraded handling and Falco counter changes, stale metrics, restart and rotation; verify coverage remains disarmed until the documented recovery procedure succeeds.
- [ ] Publish reproducible results and capability limitations; unavailable mechanisms are recorded as skipped with reasons, never as passing.

## Audit validation added by sady-ntrg

- [ ] Run SADY_TEST_AUDIT=1 TestNativeAuditMulticastWitness on a disposable Linux host with CAP_AUDIT_READ, CAP_AUDIT_CONTROL and CAP_AUDIT_WRITE; verify admission/health and unchanged operator rules/auditd PID.
- [ ] Exercise real seccomp, AppArmor and SELinux records, including permissive/log-only outcomes and compat architectures; prove missing incarnation evidence stays unknown and cannot nominate containment.
- [ ] Explicitly enable audit_manage on that disposable host, verify the four owned native/compat denial rules and real denied syscalls, and confirm unrelated operator rules survive ordinary cleanup, partial installation, lost ACK and rollback failure.
- [ ] Test multicast overflow, audit lost/backlog counters, audit/LSM policy changes, auditd restart, deadline/shutdown behavior and stale owned rules after process crash. Record skipped mechanisms with reasons.

## Audit review validation added by sady-nc1q

- [ ] Confirm steady-state USER witnesses occur once per 15 minutes (plus attachment/reprobe), auditd persistence matches that cadence, and expiry on rate-limited/filtered hosts produces the documented sticky gap and diagnostics.
- [ ] Kill a managing daemon after full and partial rule installation, restart under the state and shared host audit locks, and verify only canonical generated-session rules are swept. Confirm a second manager with a different state directory cannot remove live rules, operator lookalikes survive, and failed rollback retains exclusivity until retry/process exit.

## Canary validation added by sady-icjo

- [ ] On a disposable root/CAP_SYS_ADMIN host, run SADY_TEST_CANARY=1 TestNativeCanaryPermissionOnLiveHost. Record actual allow/deny and fallback/dequeue latency under a permission burst; confirm group/process exit releases queued requests and status never claims surviving fail-closed enforcement.
- [ ] Exercise rootless and rootful target mount views, differently named bind mounts, single-file aliases, host procfs exposure, target restarts/namespace changes, hardlinks, directory replacement, rename/deletion and bounded old-generation/crash cleanup. Verify ambiguous or stale views cannot supply object proof.
- [ ] Exercise native security_file_open attempts and successful vfs_open returns on each supported canary filesystem. Confirm the seventh attachment passes its own fresh witness, unsuccessful/inherited/passed-fd or unsupported filesystem paths cannot invent success, and only a healthy source with a prior matching absence lease can nominate canary.access.
- [ ] With attribution and remote delivery active, confirm daemon canary witnesses produce no host-alert/collector noise, host-admin access is not assigned to a target, inotify fallback stays unattributed, and overflow/watcher exit/missed witnesses/downstream loss disarm coverage.

## Network validation added by sady-4f5k

- [ ] Run SADY_TEST_NETWORK=1 TestNativeNetworkOnLiveHost on a disposable privileged Linux host; record kernel, nft, iproute2 and Podman versions, native peer/readback/witness results, and confirmed preservation of operator tables.
- [ ] Exercise real rootful bridge targets with host/LAN/metadata, IPv4/IPv6, DNS/port exceptions, existing flows, extra interfaces, shared namespaces, restart/PID/veth reuse, and firewall/TC redirect ordering. Confirm unsupported paths remain gaps and no initial launch enforcement is claimed.
- [ ] Probe actual pasta/slirp4netns helpers across rootless network modes; document exclusive ownership evidence or the current exclusion. Never install a helper-wide rule or promote source-IP/UID joins into matched packet coverage.
- [ ] Test NFLOG sequence/socket/downstream loss and sustained packet bursts, independent enforcement/observation health, stale target-table removal, multiple manager locks, crashes/partial installation/lost echo, table replacement and operator changes during rollback. Confirm generated witness traffic produces no findings or collector evidence.
- [ ] Record conntrack availability, original-tuple context and ambiguity/zone limits; context and an empty flow table must never satisfy denied-attempt attribution or enforcement.


## Containment validation added by sady-4cm5

- [ ] On a disposable rootful and rootless Podman host, opt into freeze/kill for the two allowlisted critical rules; demonstrate actual critical nomination, durable intent before command, exact-ID readback, and refusal of High/attempt/denial/gap-only findings. Record engine/version/cgroup topology and privilege limitations.
- [ ] Crash the daemon before action and after pause/kill but before result persistence; confirm only pending decisions resume, already-applied state suppresses a second command, and completed/uncertain/reset incidents never auto-rearm. Exercise container restart, PID/cgroup/name reuse and endpoint timeout without redirecting action.
- [ ] Run a bound CLI alongside the daemon, attach another CLI to the managed target, and disrupt the bind reply after commit. Confirm one breach actor, v1 launch refusal by the v2 socket, retained local-only actions, serialized root reset/unfreeze, and persistent pause after daemon exit. Verify the documented out-of-band full-ID unpause procedure.
- [ ] Migrate an attributable task outside the target cgroup before pause/kill, confirm the task is not signalled as a host PID, and retain its potentially-uncontained count and explicit uncertainty. Compare rootless engine readback against independent host observations and report falsifiable store claims as the documented trust boundary.

## Available-host evidence (2026-10-15)

See docs/validation.md. On Fedora 44 / Linux 7.2.8 / Podman 5.8.7 as UID 1000, TestNativeRecordABIAndHostCORERelocations passed all seven programs against readable host BTF, and TestNativePolicyInIsolatedNamespace passed with real veth/NFLOG/nftables in a fresh unprivileged user/network namespace. These do not establish privileged host attachment, packet attribution or the 10,000-syscall burst gate. The foreground workflow reports absent audit/eBPF/Falco/host-network mechanisms with concrete reasons. Verified containment action readback on crun delegated /container init cgroups remains unsupported (sady-z3ap). All privileged acceptance items above remain unchecked.
