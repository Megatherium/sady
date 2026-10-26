# sady

`sady` runs agent workloads in hardened, unprivileged containers and audits
their containment while they run.

It does two things, in this order:

1. **Start the container locked down.** A read-only rootfs, a non-root user,
   every capability dropped except a short allowlist, `no-new-privileges`, an
   explicit seccomp profile, private pid/ipc/uts/cgroup namespaces, and a
   minimal set of host mounts. The exact argument vector is derivable from a
   spec file and printed by `sady print-args`.
2. **Keep checking while it runs.** Every few seconds it re-reads the
   container's real state through `podman inspect` and reads the host's view of
   the workload out of `/proc`, then reports anything that deviates from the
   policy the spec asked for.

The second half is the point. Starting a container hardened is a one-shot
event; an agent that runs for hours is exposed to drift, and the things worth
alerting on are invariants, not exploits: a process in the container appearing
in a *host* namespace, container-root turning into real host root, a mount that
was not there at startup, a writable path nobody declared.

## Quick start

Building requires Go 1.25 or newer.

```sh
mkdir -p /var/lib/sady/scratch
cp examples/agent.yaml spec.yaml   # then edit image, scratch path, command

go build -o sady ./cmd/sady

./sady print-args -f spec.yaml            # see exactly what will be run
./sady run       -f spec.yaml             # start and supervise
./sady verify    -f spec.yaml             # audit a container already running
./sady checks                           # list the checks that get applied
```

The host daemon can be started with `./sady daemon -f examples/daemon.yaml`
after editing the UID, socket group and Podman service endpoint. `./sady status
--socket /run/sady/daemon.sock --store user-1000` reports bound targets and
coverage. `sady run` prepares with the daemon, launches with per-launch labels,
and binds the full Podman ID. It falls back to local-only monitoring if the
daemon or its configured store is unavailable under the default
`--on-daemon-absent=warn_local` policy. Use `--on-daemon-absent=refuse` or a
strict `daemon` requirement in the workload spec to refuse that downgrade.
The daemon journals bound identities and incident decisions in its configured
`state_dir` and reconciles them with Podman after restart.
Status reports source health, loss counters and per-target objective coverage.
Snapshot polling checks live cgroup tasks (including threads) and verifiable
live descendants by host PID and start time. Each target reports scan counts,
unreadable tasks, timeout and last success. Its durable mount/UID baseline is
explicitly a post-start observation; it cannot prove earlier containment.
The daemon consumes raw source observations through a PID/start-time graph.
It reports matched, ambiguous or unknown attribution, tracks known tasks that
leave a target cgroup, and exposes recent host alerts to root through status.
The graph rebuilds from fresh proc evidence after restart; UID or ancestry
alone cannot assign an event to a target.
The rule evaluator joins bounded snapshot/event evidence, reports coverage
gaps, and journals observe-only incident candidates for verified host namespace
entry. Canary rules require independent host-only object proof from a future
adapter. Status includes recent finding summaries and candidate rule/evidence IDs.
Configured remote delivery uses an authenticated HTTPS collector, durable
ordered replay and acknowledged source-health heartbeats. Status reports its
backlog, spool exhaustion and evidence losses. The independent collector
component persists receipts and detects missed heartbeats; see
[the delivery contract](docs/daemon.md#implemented-collector-delivery).
The native Linux x86_64 event adapter requires a verified kernel attachment,
safe test events and independent target attribution before meeting event-time
requirements. Optional Falco JSON ingestion retains supplemental alerts with
explicitly unknown incarnation evidence; it cannot meet those requirements.
See [sensor setup and limits](docs/daemon.md#implemented-kernel-and-falco-adapters).
Kernel audit multicast ingestion includes seccomp and LSM denials, with opt-in
owned syscall rules. Its records retain unknown incarnation and cgroup evidence;
see [audit setup and limits](docs/daemon.md#implemented-audit-ingestion).
Root-owned empty canaries, bounded rotation, mount-view absence proofs and
fanotify/inotify observation are implemented; completed native opens can nominate
only with fresh independent target proof. See [canary setup and limits](docs/daemon.md#implemented-host-canaries).
Optional nftables rules use a measured rootful veth peer, rule readback and a
fresh dropped-packet witness. Status separates packet attribution, verified
enforcement and supplemental conntrack context. Rootless and shared network
paths report gaps. See [network setup and limits](docs/daemon.md#implemented-network-observation-and-rules).
Continuous pre-execution coverage is always refused
until a tested launch hook exists. Managed launches no longer use `--replace`;
an existing name must be resolved explicitly.
Bound launches transfer breach action ownership to the daemon's host policy.
The default is observe-only; opt-in pause/kill requires allowlisted critical
evidence, a durable intent and fresh immutable identity checks. Local-only
launches retain the spec's breach action. See [action verification and limits](docs/daemon.md#implemented-verified-containment).
The daemon combines its host launch requirements with workload minimums; a
workload cannot weaken the host requirements.

For installation as a root-owned systemd service, socket authorization,
collector deadman setup and frozen-target recovery, see the
[operator runbook](docs/operations.md). `make build` and `sudo make install`
provide the service layout with initial root-only, observe-only configuration.

Exit codes: `0` nothing high or worse, `1` a high finding, `2` a critical
finding, `3` the monitor itself failed.

## What the report looks like

Findings carry a severity, the check that produced them, a resource, and the
evidence behind them. Approved exceptions are reported too, at `info`, so the
writable surface is never implicit:

```text
[info]  filesystem/filesystem.mounts /scratch: approved exception: /var/lib/sady/scratch
        is writable at /scratch inside the container
        declared reason: agent workspace, persisted between runs; the workload can
        create, modify and delete anything in this path
[low]   filesystem/filesystem.tmpfs /tmp: writable tmpfs at /tmp (rw,nosuid,nodev,noexec,size=64m)
[high]  filesystem/filesystem.mounts /data: undeclared mount /srv/data writable at /data
[crit]  boundary/boundary.namespace_leak mnt: container process joined the host mnt namespace
```

`--format json` emits one JSON document per verification pass (newline
delimited) for report ingestion. Daemon delivery uses the authenticated receipt
contract linked above.

## Checks

| Check | Reports |
|---|---|
| `identity.user` | container running as root, or as the image default (usually root) |
| `privilege.privileged` | the container is privileged at all |
| `privilege.capabilities` | forbidden capabilities (critical) and anything outside the allowlist |
| `privilege.no_new_privileges` | missing `no-new-privileges` |
| `privilege.seccomp` | requested profile not active, or no profile recorded at all |
| `privilege.apparmor` | explicitly unconfined profile |
| `privilege.selinux` | unconfined or missing process label |
| `filesystem.rootfs` | writable rootfs |
| `filesystem.mounts` | host runtime sockets, host root, sensitive host paths, undeclared and writable-when-should-be-read-only mounts, plus the approved writable exceptions |
| `filesystem.mount_options` | shared/slave propagation that can leak mounts to the host |
| `filesystem.devices` | raw block devices, `/dev/mem`-style nodes, undeclared device nodes |
| `filesystem.tmpfs` | writable in-memory filesystems, and exec-enabled ones |
| `isolation.namespaces` | pid/ipc/uts/cgroup not private |
| `isolation.network` | host network namespace |
| `isolation.userns` | host user namespace, which turns container-root into host-root |
| `boundary.namespace_leak` | a container process sitting in a **host** mount/PID/IPC/UTS/cgroup/net namespace; [user namespace comparison is excluded](docs/daemon.md#host-user-namespace-decision) |
| `boundary.credentials` | container process running as real host uid 0 |
| `boundary.mount_drift` | a mount that appeared after startup |
| `runtime.liveness` | exited, crash-looping, unexpected restarts |
| `runtime.resource_limits` | no pid limit |

Boundary checks that cannot be evaluated report `cannot verify ...` rather than
silently passing. A monitor with no view of the host side of the container is
itself a blind spot.

## Layout

```
cmd/sady                 CLI: run, verify, print-args, checks, version
internal/spec            the spec file: workload, policy, monitor settings
internal/harden          spec -> hardened engine arguments
internal/engine          the engine boundary: State, Engine interface
internal/engine/podman   podman adapter, incl. inspect decoding
internal/verify          the checks and the host prober
internal/hostproc        /proc reads: namespaces, credentials, mount table
internal/report          severity -> log level, dedup, exit codes, rendering
internal/monitor         the supervision loop
internal/daemon/identity host task graph and independent observation attribution
integration              tests that use a real podman
```

Two design rules hold the shape together:

- **The spec is the only source of truth.** It is used once to render engine
  arguments and again as the expected baseline that live state is compared
  against. A gap between the two is a bug in the engine adapter, and the
  mount/identity checks make it visible.
- **Checks are pure.** A check takes observed state and returns findings. It
  never shells out and never mutates anything, so the whole check set is
  testable against recorded `podman inspect` output with no container
  involved.

## Extending

- **Another engine:** implement `engine.Engine` and map its inspect output
  onto `engine.State`. Nothing above the boundary changes.
- **Another check:** write a `CheckFunc` (or any `Check`), add it to
  `verify.DefaultChecks`, and give it a test. Choose the severity by what the
  condition enables, not by how alarming it sounds: a missing pid limit is a
  DoS surface, not an escape.
- **Remote reporting:** `monitor.Options.OnPass` hands you every report; the
  `report` package already knows how to render it as JSON.
- **Stronger isolation:** `spec.Policy` and the args renderer are the seam.
  Switching to a gVisor or Kata runtime is a renderer change plus a new
  `runtime.*` check, not a redesign.

## Tests

```sh
go test ./...                        # unit tests, no container needed
go test -tags integration ./...      # real containers via podman
```

The opt-in daemon recovery workflow, recorded host results and outstanding
privileged release gates are in [docs/validation.md](docs/validation.md).

## Known limits

- Egress policy is recorded in the spec and verified only as "not the host
  network namespace". Actual filtering belongs on the host (nftables), which
  this project does not manage.
- Mount drift compares against the mount table observed on the first
  verification pass. A container that is tampered with between start and that
  first pass is not detected by this check.
- Host-side namespace comparison uses pid 1, falling back to the monitor's own
  namespaces when pid 1 is unreadable.
- This is namespace isolation, not a hypervisor boundary. A threat model that
  includes deliberate kernel exploitation against the agent wants a microVM.
