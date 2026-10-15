# `sady daemon` — host monitor design

`sady run` currently starts a detached Podman container and checks its init
process and engine state until the container exits. This design adds a host
daemon that watches registered agent workloads, detects attempted and observed
boundary violations, and can contain a workload when the evidence is strong.

The signal catalogue comes from [1.md](1.md) and [2.md](2.md). Those notes use
LXC examples; this repository currently runs Podman. The daemon must resolve
Podman cgroups, namespaces, labels and network mode from the *actual* container
rather than assuming LXC paths or that every host runs Falco. The host shares
its kernel with the workload. No host resident sensor can guarantee detection
or containment after a kernel or host root compromise.

## 1. Contract and threat model

- The daemon supervises containers created by `sady run` and explicitly
  adopted containers whose identity and policy can be verified. Merely seeing
  an arbitrary container on the host does not make it a managed target.
- It verifies hardening already expressed by `spec.Spec`: rootless or otherwise
  unprivileged user namespace mapping, read-only rootfs, minimal mounts and
  devices, dropped capabilities, seccomp, a confined LSM profile where the host
  provides one, and no exposed engine socket. `sady run` continues to enforce
  these at creation. A daemon finding cannot repair a weak launch.
- It combines available host event streams with periodic `/proc` and Podman checks.
  A denied escape attempt and a successful boundary crossing are different
  findings. Missing visibility is a finding, never a clean pass.
- It can freeze or kill the *container's current cgroup* and optionally cut
  its network path. A process that already migrated out of that cgroup, or a
  kernel exploit, may survive. The action result must say what was confirmed.
- Evidence is sent to a remote collector when configured. A collector must
  implement heartbeat expiry and delivery acknowledgement; local spooling
  alone does not protect evidence from a host compromise.

The immediate threat model is hostile dependencies, prompt injected commands,
and arbitrary code run by an agent. Deliberate kernel exploitation calls for a
VM boundary. The daemon improves detection and response on a shared kernel;
it does not turn a container into a VM.

## 2. Evidence and coverage model

Do not select a single “best tier” for a capability and discard the others.
An event stream can catch a short lived attempt; a poll can catch a persistent
state that the stream missed. Keep both, and record their distinct limits.

Each mechanism has `available`, `active`, `healthy`, `loss_count`, `scope`, and
`last_event_or_check`. A startup probe is `active` only after a real attach,
subscription, or harmless test event succeeds. Reprobe on startup, target
registration, explicit request, configuration change, and source failure;
check source health continuously. Kernel version, an executable on `PATH`, or
the existence of a pseudo-file only justify *trying* the mechanism.

| Signal | Preferred source | Fallback and limit |
|---|---|---|
| Syscalls and task identity | Tested host eBPF tracepoints/LSM hooks, or a validated Falco/Tetragon event feed | Audit rules and ingest when permitted; otherwise no event-time view. Polling cannot reconstruct attempts. |
| Namespace and credentials | Event-time observation plus `/proc` of all attributable live tasks | `/proc` polling alone; may miss a short lived crossing or a process that leaves the tracked cgroup. |
| Seccomp and LSM denials | Audit stream with target attribution | Journal ingest when the host logs those denials; disabled or unlogged seccomp decisions are invisible. |
| Host-only canary access | Tested fanotify permission events or attributable audit/eBPF filesystem events | inotify can report an access but has no initiating PID and cannot authorize automatic action alone. |
| Egress attempt | Host nftables rule with a target-specific match and counter/log record | Conntrack only sees flows that reach conntrack, usually successful or sufficiently advanced; rootless `pasta`/`slirp4netns` attribution needs a tested mapping. |
| Containment | Tested cgroup v2 freeze/kill for the exact target path; engine pause/kill | A tested v1 freezer can freeze its hierarchy, but v1 has no equivalent atomic `cgroup.kill`. All methods miss processes that already moved away. |
| Remote evidence | Authenticated, acknowledged collector stream and heartbeat | Bounded local spool; loss of remote delivery is reported. |

Capability results distinguish `absent`, `blocked`, `failed`, `active`, and
`degraded`. Report a blind spot by *lost detection objective* (for example,
“no event-time namespace observation”), not one low severity finding for each
missing optional probe. Do not rank severity solely by which sensor failed.
Report probe error, current fallback, scope, and whether auto-action is still
armed. Polling requires readable host `/proc` and a working engine inspect; it
is not universally privilege free.

`internal/verify` remains the policy verifier for snapshots. A new event
reducer checks temporal facts such as attempted `setns` or denied `bpf`.
Events must not be forced into a synthetic `verify.Input`: that type represents
one inspected state and cannot express a syscall result, target fd, process
lineage, or a denial. Both paths emit `finding.Finding` with a shared rule ID,
target identity, source, event time, observed fields and confidence. A poll
finding and an event finding may corroborate each other, but need not have
identical severity or evidence.

## 3. Registration and attribution

### Launch handshake

The current `Engine.Run` uses detached `podman run --replace`; the daemon cannot
claim coverage during that launch if it only registers after `Run` returns.
Change the run path as follows:

1. `sady run` validates the spec, renders the exact engine args and asks the
   daemon to `prepare` before starting. The daemon returns a random per-launch
   ID and states whether mandatory sensors and the configured collector are
   ready. A strict policy refuses launch if they are not; the default reports
   a visible local-only downgrade.
2. The client launches with labels for the launch ID and policy digest. Labels
   aid discovery; they are not authentication. Record Podman invocation
   options and renderer version as well as the spec digest. Rendered args are
   checked against the submitted spec, but the client still controls both.
   Managed launches reject raw engine arguments that the daemon cannot
   validate against host policy. Do not let `--replace` remove a live bound
   target; a replacement requires an explicit stop/finalize first.
3. Immediately after start, the client sends the immutable container ID. The
   daemon independently inspects that ID using the correct Podman user/store,
   verifies labels, started time, init PID and cgroup path, and takes the first
   host snapshot. Never use the reusable container name as an action target.
   A failed binding is a finding and cannot arm containment.
4. The daemon reconciles Podman events and inspections until the container
   exits. Client heartbeat loss does not unregister a live container. A
   graceful client exit does not end daemon supervision while it still runs.

After binding, the daemon is the sole containment decision maker. Refactor
the current `monitor.Monitor` action path so the local loop reports findings
but cannot independently freeze a target under a different threshold. If no
daemon binds, retain the explicitly configured local action policy and report
that there is no daemon event coverage or remote heartbeat.

There remains a gap between process start and the first successful binding
unless a launch wrapper or runtime hook supplies trustworthy identity before
execution. Record that gap in the coverage report. For a policy requiring
continuous event coverage, implement and test such a hook before claiming the
guarantee; otherwise refuse to launch under that policy.

If a strict launch starts but `bind` fails, stop the exact new container ID
within a deadline, verify exit, and report the exposure window and any failed
stop. A post-start binding failure cannot be turned into a pre-start refusal.
For a non-strict launch, explicitly switch to local-only monitoring and its
configured local action policy.

Use a versioned Unix socket with `SO_PEERCRED` and restrictive filesystem
permissions. A user may register only containers in the Podman store they own;
the daemon must authorize **each** command (`prepare`, `status`, `reprobe`,
`reset`, `unfreeze`, `adopt`) separately. A global bearer token stored beside
the socket adds little: a caller able to read it can replay it, and a kernel
keyring does not “seal” a token against host root. Omit that token. Do not
allow an untrusted client to choose a weaker policy, broaden `allow_users`,
or request arbitrary engine actions. A root daemon must treat engine inspect
data, labels, spec paths and client messages as untrusted input.

### Task identity

Primary attribution uses the observed cgroup v2 ID/path at event time and
the exact container ID. On v1, resolve each relevant hierarchy and mark
cross-hierarchy ambiguity as degraded coverage. Track each process by host
PID *and* start time (or a pidfd where possible), parent linkage, initial
cgroup, and namespace inodes. Refresh this graph from fork/exec/exit events
and `/proc` scans. This helps follow a descendant if it moves to another
cgroup, but cannot guarantee attribution after lost events or a kernel
compromise. A PID or cgroup path alone can be reused. A UID or audit `auid`
alone is not a target identifier.

At registration, record the host namespace inodes and the target init's
namespace inodes, user mapping, and allowed exceptions. Compare **every
attributable live task**, not only the init process, to host namespaces. A
workload may create private namespaces. Entry into a host namespace that was
not an approved launch configuration is high confidence evidence; a container
intentionally configured for host networking must not trigger that rule.
Initial user-namespace membership is explicitly excluded from this boundary
comparison; see the host user-namespace decision below.
Host UID 0 is meaningful only after reading credentials from the host's
namespace and comparing them with the expected UID map. Capture read errors
and scan gaps as unknown, not clean.

On restart, reconcile recorded launch IDs against live containers in the
authorized Podman stores, then rebuild process identities. Do not trust labels
or a client supplied baseline alone. A baseline captured *after* the workload
began cannot prove there was no early mount or namespace change. Retain the
gap and the last remotely acknowledged event sequence in the report.

## 4. Detection policy

Rules are scoped to a target only after attribution. Event evidence includes
PID/start time, target ID, cgroup/namespace at event time, syscall result,
resolved object where available, sensor and loss status. Path strings from
syscall arguments are untrusted: use kernel resolved objects or filesystem
watch identities when possible. A failed syscall is an *attempt*, not proof
of access. An unattributable critical host event is sent as a host alert, not
silently assigned to a nearby container.

| Event or invariant from `1.md`/`2.md` | Response |
|---|---|
| Unapproved task in host mount, PID, IPC, UTS or cgroup namespace; host UID 0 outside expected mapping | Critical, eligible for containment with verified identity. Host network sharing is High. Initial user-namespace inode equality is explicitly excluded; see the host user-namespace decision below. |
| Attributed access to a host-only canary | Critical, eligible for containment if the canary was proven absent from container mounts and the sensor supplies a reliable task identity. |
| Write to v1 `release_agent`/`notify_on_release`, foreign `cgroup.procs`, `/proc/sys/kernel/core_pattern`, or other protected host kernel state | Critical when the resolved object is host owned and the write succeeds; failed attempts remain high. |
| Cross-boundary `ptrace` or `process_vm_writev`, raw block device or `/dev/mem` access, host engine socket access | Critical on confirmed target/object match; failed attempts high. |
| `init_module`, `finit_module`, `kexec_load`, unexpected `CAP_SYS_ADMIN`/`CAP_SYS_MODULE`/`CAP_MKNOD`/`CAP_BPF` | Critical for a successful host-affecting operation or capability in the initial user namespace; unexpected capability confined to a private user namespace is drift requiring investigation. Attempted denied syscall is high. |
| `setns`, `unshare`, `mount`, `pivot_root`, `mknod`, `bpf`, `perf_event_open` without a proven host target | Record attempts and correlate; never auto-contain from one ordinary call. |
| Seccomp, AppArmor or SELinux denial | Record and correlate with target; a burst or sequence is high. Denial logging requires the policy and host audit path to emit it. |
| New device node or mount not in the pre-start/declared baseline | High pending object verification; promote if it exposes a protected host device or path. |
| Host SSH/API/LAN/metadata egress contrary to policy | High attempted connection; enforcement depends on a separately verified host rule. |

Use a bounded per-target sequence window, for example a denied `setns`
followed by observed host namespace entry, or a host proc mount followed by a
successful host `core_pattern` write. Preserve every contributing event.
Sequences must match event order and successful/failed results. Canaries and
host namespace entry are already strong enough without a sequence. Suppress
expected setup events by a documented, short launch phase; do not whitelist
everything emitted by a process merely because it is young.

### Event sources

- **eBPF or existing sensor.** Prefer tracepoints and verified LSM hooks for
  needed fields. `CAP_BPF`, `CAP_PERFMON`, BTF, lockdown policy and LSM order
  are probe inputs, not proof a program can load. Attempt the actual attach,
  emit a harmless test event, and track ring/perf buffer losses. BPF ring
  buffers are bounded and can drop records. Falco/Tetragon interop is an
  adapter for a *documented, configured output* with equivalent fields; no
  generic gRPC stream is assumed. Interop may have weaker attribution.
- **Audit/LSM/seccomp.** Install narrowly scoped `sady_*` audit syscall and
  path rules only in explicit manage mode, after checking audit is enabled,
  mutable and not controlled by an operator policy. Include native syscall
  architectures present on the host. Audit cannot generally filter by
  container cgroup in a portable rule; ingest events and correlate using
  PID/start time and cgroup snapshots, with an `unknown` result when that
  fails. Do not filter `auid!=0`: container tasks often inherit an unset or
  shared login UID. Prefer audit multicast with `CAP_AUDIT_READ`; coordinate
  with auditd and observe backlog/lost counters. Journal/file ingest is a
  degraded fallback with measured gaps. Never overwrite or silently reload
  the operator's audit rules.
- **Canaries.** Create root-owned, empty, harmless, unpredictable files on
  host-only paths such as `/root`, `/etc`, and `/var/lib`; use a safe creation
  method that rejects symlink traversal and verify they are absent from the
  target's mount view. They contain no real credentials. Watch the actual
  inode/filesystem object. Test fanotify permission mode with
  `CAP_SYS_ADMIN`, response latency and a fail-open/fail-closed policy before
  arming denial. A listener that dies must be treated as lost enforcement.
  Audit/eBPF can observe access after the fact. inotify reports access
  without a PID and cannot drive a targeted
  freeze. Watch old canaries through rotation, with a bounded retention plan.
- **Network.** A host nftables rule can enforce and log a scoped destination
  policy when the target's packet identity is stable and tested. Conntrack is
  contextual telemetry, not proof a denied connection was attempted. For
  rootless `pasta`/`slirp4netns`, verify which process/mark/interface remains
  attributable on this host before advertising coverage. The spec's
  `allowed_egress` currently documents intent; a daemon must not claim it is
  enforced until a corresponding host rule is installed and tested.
- **Polling.** Keep the existing verifier pass, but extend host probing from
  container init to all attributable tasks and detect PID reuse. Inspect
  namespace, credentials, cgroup, capabilities, mount table and device
  exposure. Interpret `CapEff` in the process's user namespace; it does not
  by itself prove hostwide capability. Poll/stream disagreement triggers an investigation finding with
  both timestamps and scopes; timing differences are not automatically
  sensor tampering.

## 5. Interdiction

Only an allowlisted critical rule with verified target identity may auto-act.
The shipped configuration is observe-only. Operators explicitly enable
`freeze` for canary access and unexpected host namespace entry after testing
their host. `mount`, `unshare`, `setns`, one denial, or a missing sensor never
trigger automatic containment by themselves. Loss of sensors can instead
block new strict launches.

Action sequence:

1. Persist and attempt remote delivery of the evidence and the proposed
   decision; do not wait indefinitely for the collector. Mark the target
   untrusted and prevent a second simultaneous action.
2. Where a verified host firewall rule exists, cut target egress promptly;
   do not assume a freeze stops already established network effects.
3. Freeze the exact cgroup v2 path or pause the exact container ID. On a v1
   host with a working freezer, use its exact target hierarchy. Verify
   `cgroup.events:frozen=1`, v1 `freezer.state=FROZEN`, or engine state with
   a deadline; a successful write is not a completed freeze. On failure,
   report it and consider the configured kill fallback. `cgroup.kill` kills
   only tasks still in that cgroup subtree; engine kill and v1 process
   iteration have the same escaped-process limitation.
4. Record the result, remaining attributable tasks outside the cgroup, and
   any uncertainty. Do not auto-kill a purported escaped host PID from a
   single namespace/cgroup match. A separate, explicitly enabled response
   requires PID identity revalidation and independent corroboration.

Actions are idempotent per incident and tied to immutable container ID plus
launch ID; an operator resets or unfreezes them. A daemon restart must not
silently rearm or unfreeze. A frozen workload might remain running indefinitely
if the daemon dies; the operator needs an out-of-band unfreeze procedure.
Containment never reports “escape stopped” unless every attributable escaped
task was accounted for, which generally cannot be guaranteed.

## 6. Operation and failure behavior

- Collector records use monotonically increasing per-host sequence numbers,
  boot ID, event time, send time, target ID, source health and drop counters.
  Require authenticated transport, acknowledgements and a bounded, durable
  spool. Send heartbeat every 10 seconds and alert remotely on expiry,
  counter jumps, source loss, or delivery backlog. A zero-event period alone
  is ambiguous; use explicit heartbeat/source health to identify silence.
- Rate-limit and deduplicate findings by rule and target while preserving
  counts and first/last times. Never rate-limit away a loss counter or action
  result. Overfull event queues and audit/BPF drops are visibility failures.
- Reconcile live engine state even if the client socket disappears. If the
  Podman store or engine is unavailable, report which checks stopped. A daemon
  restart, changed audit policy, removed canary, missing namespace reference,
  unreadable `/proc`, or changed network rule causes a coverage transition
  and a remote alert. Do not silently reinstall operator-managed policy.
- Scope policy management narrowly: audit and nftables installation are
  separate explicit options, with owned rule identifiers, dry-run previews,
  rollback on partial install, and checks that operator rules remain intact.
  Never chmod cgroup pseudo-files to “fix” a v1 release-agent exposure.
  Report the dangerous mount/ownership and fix the container's mount and
  privilege configuration instead.

Example daemon configuration (control-plane fields are implemented; source and
action workers follow in later slices):

```yaml
socket: /run/sady/daemon.sock
socket_gid: 1000              # optional group allowed to connect
state_dir: /var/lib/sady
allowed_users: [1000]          # authorize against each user's Podman store
stores:
  - id: user-1000
    owner_uid: 1000
    kind: rootless
    socket: /run/user/1000/podman/podman.sock
launch:
  on_daemon_absent: warn_local  # or refuse
  require_continuous_events: false
sources:
  audit_manage: false
  nft_manage: false
  prefer: [ebpf, external_sensor, audit, poll]
  falco_json: ""              # optional root-owned Falco JSON output
canary:
  enabled: true
  paths: [/root, /etc, /var/lib]
collector:
  url: https://logs.internal:8443/sady
  token_file: /etc/sady/collector.token # Private, owned by the daemon user.
  ca_file: /etc/sady/collector-ca.pem  # Optional; otherwise system roots.
  heartbeat: 10s
  max_spool_bytes: 1073741824
interdict:
  action: log               # log | freeze | kill
  auto_rules: [canary.access, boundary.host_namespace]
  require_confirmed_identity: true
```

Per-workload spec additions can require the daemon, event-time coverage,
canary attribution, or remote delivery before launch. Such requirements may
only strengthen the daemon's host policy. The binding response lists each
requirement and the mechanism that satisfies it; unmet strict requirements
refuse launch rather than silently falling back to polling.

The daemon control plane is available through `sady daemon -f
examples/daemon.yaml`. The socket uses protocol version 2 with a four-byte
big-endian length prefix and a 1 MiB JSON message limit. Each connection
handles one request. `SO_PEERCRED` authorizes registration against the
operator-configured store owner; `reprobe`, `reset` and `unfreeze` require root.
`sady coverage` is a read-only alias of `status`. The packaged systemd unit,
root-owned installation layout, socket group setup, collector deadman setup
and incident recovery procedures are in the [operator runbook](operations.md).
Store trust/limitations are exposed in status, including the rootless engine
readback boundary. Startup logs each store's trust and source health; a
one-second sampled reporter logs source state/session/loss/reason transitions
without repeating unchanged health-check timestamps. Socket availability and
systemd's active state are not claims that probes or coverage are ready.
Unsupported protocol versions return `incompatible_version` and the supported
version list. Status and prepare report binding and source gaps explicitly.
Busy connections receive `server_busy`; shutdown stops accepting new work and
waits for in-flight requests to finish. Request panics return `internal_error`
without taking down the daemon.

The daemon binds launches by full Podman ID in the operator-configured store,
recorded start time, init PID, cgroup and launch labels. It compares Podman's
recorded `Config.CreateCommand` against the prepared arguments. That command
format has been validated in one manual rootless Podman cycle; a Podman version
change may alter it and cause binding to fail. The packaging integration tests
should cover each supported Podman version before claiming compatibility.
Launch IDs are single use and expire independently of new prepare calls. The
daemon continues reconciling bound IDs after the client exits. It now journals
prepare, bind, lifecycle, incident intent, action result and operator reset
records under the configured `state_dir`, and rechecks recovered IDs in their
authorized Podman stores before reporting them as monitoring. A truncated
final journal frame is discarded with a recovery warning; checksum corruption
refuses daemon startup. Finalized targets are retained for at most seven days
and capped at 256 in the registry. Periodic compaction removes superseded
records and pruned targets from disk. Status exposes each target's
`target_ref` for an authorized operator reset. Reset of a known target with no
incidents returns an explicit zero count and "no incidents to reset" message.
Status reports `journal.state` as `ok` or `faulted`, with the error summary for
a fault. Torn-tail recovery includes a warning, host boot ID and recovery
timestamp under `journal.recovery`; it clears on the next clean daemon startup.
Remove events for bound IDs
trigger at most one full store scan per five seconds; the five-second periodic
scan processes queued hints and catches missed events. Binding failures remain
visible in status. The source supervisor now reports source attach evidence,
health, scope and losses, plus coverage per registered target and objective.
Snapshot polling, native events, supplemental audit/Falco, host canaries and
authenticated durable collector delivery are implemented. Event-time coverage
requires actual healthy attachment and independent attribution. Canary absence
is measured per bound target after an anchored snapshot; a strict canary
requirement before creation/bind still refuses launch. Continuous pre-execution
coverage remains unavailable. Configuring a preferred source or canary does not
advertise active coverage. Remote delivery
requires an acknowledged fresh heartbeat and a healthy local spool; setting a
collector URL alone cannot satisfy it.

Every daemon store inventory operation has a ten-second deadline, covering
the complete managed-container scan rather than each individual Podman
subcommand. Control request handlers also respect the shorter five-second
socket budget, reserving time to return a degraded response. Startup checks
stores concurrently; each store has an independent periodic worker. A timed
out list or bind inspection leaves the store's existing targets `uncertain`
and retries continue. Event subscriptions have ten-second leases and reconnect
after two seconds; an idle subscription's lease expiry alone does not prove
store failure. Independent inventory checks establish store availability.

The daemon owns breach actions for bound targets, including observe-only
policy. Local-only launches retain the spec's action. Version 2 rejects older
launchers that could act locally after binding; update daemon and CLI together.
An unusable/lost bind reply can follow a committed binding: a non-strict
launcher then reports uncertain binding and disables local breach actions.
A strict launcher retains its exact-ID launch-abort stop/kill procedure.
Attaching to a container bearing `sady.managed=true` also suppresses local
actions because it may already have a daemon owner.

Reconciliation checks identity by full ID, init PID and start time. A legitimate
container restart changes those values, leaving the target `uncertain` with no
automatic rebind path today. A later identity-aware rebind flow must verify the
new process before monitoring can resume. After a daemon restart, recovered
targets stay uncertain until the configured store confirms their exact ID,
launch and policy labels, recorded creation command, start time, init PID and
cgroup path. An interrupted bind attempt appears as unbound instead of silently
becoming a monitored target.

For rootless stores, the Podman socket and its inspection metadata are owned by
the store user. That user can fabricate a target for their own store; bound
status therefore does not attest to that user's integrity. Binding alone adds
no action privilege beyond the user's Podman service. Host-side identity
corroboration is required before future privileged daemon actions.

Workloads can express minimums under `daemon` in their spec, for example
`daemon: {required: true, event_time: true, remote_delivery: true}`.

The daemon should run with only the privileges its enabled probes and actions
need. A rootful service is a high-value attack surface: validate paths and
message sizes, avoid shell command strings, bind to a dedicated Unix socket,
and keep collector credentials outside the container mount set. Rootless
operation is useful but may lack hostwide audit, fanotify permission events,
firewall control and cross-user `/proc` access; show those exact gaps.

## 7. Implementation architecture

### Process and ownership boundaries

Ship one `sady` executable with `run`, `verify`, `daemon` and operator
subcommands. The service invokes `sady daemon`; a normal user invokes
`sady run`. These are separate OS processes with their own credentials.
Keep the service executable root-owned and unwritable by workload users.
There is no daemon self-exec of `sady run`, and shared packages must not do
privileged work during initialization. A second daemon binary would add
packaging and version coordination without adding a process boundary now.
Revisit a split if the privileged service needs an independently updated or
materially smaller artifact. A running daemon may still be older than a
newly installed CLI, so the socket protocol needs version negotiation in
either layout.

One `sady daemon` process runs on the host. `sady run` remains the workload
launcher and CLI reporter. The daemon owns breach actions for bound targets;
the CLI acts for local-only launches. The daemon owns the Unix socket, target
registry, snapshot polling, host sources, durable remote delivery and verified
action executor. Findings go to its structured log and configured collector.
Podman remains the authority for container lifecycle facts. The
collector is an independent service; the daemon cannot configure its deadman
alert from the host it watches.

```text
sady run -- prepare --> daemon control API -- policy/coverage --> run
    |                                                        |
    +-- Podman run with launch labels --> bind(container ID) -+
                                  |
          Podman inspect/events ------> target registry <------ host /proc
                                            |
 audit / eBPF / canary / network --> source supervisor --> attribution
                                            |                  |
                                            +--> snapshot + event evaluation
                                                          |
                                                   findings + coverage
                                                          |
                                               incident decision (one owner)
                                                /                 \
                                       action executor       durable outbox
                                                              |
                                                       remote collector
```

Treat all client messages, Podman metadata, process paths, and sensor payloads
as untrusted. The socket authorizes a peer and its Podman store; target binding
still requires an independent inspect. Sensor events enter the policy engine
only after normalization and attribution. The action executor accepts only a
persisted decision containing an immutable target identity, never a free-form
PID, name, cgroup path, or shell command from the API.

For a rootless Podman store, resolve the operator-configured endpoint and
owner from the authenticated peer; never accept an arbitrary socket or store
path supplied by the client. Inspect data is corroborated with host PID,
cgroup and namespace facts before it becomes action authority. If the store
cannot be inspected in that context, binding remains unavailable.

### Package map and interfaces

| Package | Owns | Does not own |
|---|---|---|
| `cmd/sady` | `daemon`, `status`, `reprobe`, `reset`, `unfreeze` CLI commands and `run` integration | Policy evaluation |
| `internal/daemon/protocol` | Versioned, length-limited socket messages, peer credentials and per-method authorization | Podman or kernel reads |
| `internal/daemon/config` | Host policy, per-workload stronger requirements, validation and effective-policy calculation | Runtime capability claims |
| `internal/daemon/registry` | Target state machine, immutable identity and reconciliation | Sensor-specific parsing |
| `internal/daemon/store` | Crash-consistent registry/incident journal and collector outbox cursor | Severity decisions |
| `internal/engine/podman` | Run with labels, inspect/list/events/action by immutable ID in an authorized store | Daemon policy |
| `internal/daemon/source` | Source lifecycle, active probes, bounded ingestion, health and drop accounting | Findings or actions |
| `internal/daemon/identity` | PID/start-time graph, cgroup/namespace attribution and scan coverage | Policy severity |
| `internal/daemon/evaluate` | Snapshot checks, event rules, correlations, coverage findings and incident candidates | Engine actions or network writes |
| `internal/daemon/action` | Idempotent, verified freeze/kill/network actions by target identity | Deciding if a finding merits action |
| `internal/daemon/collector` | Sequenced durable outbox, delivery acknowledgements and heartbeat | Target attribution |

Use narrow interfaces at the boundaries: `EngineInventory` adds `InspectID`,
`ListManaged` and lifecycle events without forcing unrelated engines to
implement them; `Source` exposes `Probe`, `Start`, `Health` and `Stop`;
`IdentityResolver` returns `matched`, `ambiguous` or `unknown` with evidence;
`ActionExecutor` returns a verified result. Source-specific code belongs in
adapters under `source/` (audit, eBPF, fanotify, network, external sensor).
The core should be testable with recorded inspect snapshots and event traces.

The implemented supervisor registers one adapter per mechanism (at most 32),
and owns independent lifecycle/health workers. `Probe` establishes availability
and measured scope; only `Start` returning real attach/test evidence and an
exit channel can establish active coverage. Its context bounds attachment;
the adapter owns subsequent workers and `Stop` must cancel and join them.
Probe, attach, health and stop calls each have a ten-second context limit.
Failed stop prevents a second attachment until the original worker can be
joined. Operator `reprobe` performs a fresh stop/probe/attach cycle. The control
handler waits at most four seconds (or the shorter request context) to leave
time for a reply within the five-second socket deadline. A longer refresh
returns `source_reprobe_pending` with current source status, while queued
lifecycle work continues independently of the request. `sources[].reprobe`
records the latest accepted refresh's `queued`, `running`, `completed` or
`failed` state, request/start/completion timestamps and failure message.
Check it with `sady status`; completion describes the lifecycle operation,
and actual source availability/health still gates coverage. Each source permits
one queued reprobe behind its active work; further requests return an explicit
queue-busy error. Queued work receives a failed completion on shutdown.

Health is checked every five seconds and expires after fifteen seconds, even
between timer ticks. An idle event stream may remain healthy when explicit
health checks succeed. Worker exit changes coverage independently of a slow
health call; a late health result cannot rearm an exited source. Failed or
invalid health checks disarm coverage while preserving the last valid
`last_check` timestamp; a successful fresh sample can advance it again.

Each adapter has a 128-observation ingress queue and the shared downstream
queue also holds 128 observations. Emit never waits for consumers. Overflow,
invalid observations and sensor loss notifications disarm that source's
coverage immediately. Sensor counters are also checked during health polling.
A healthy heartbeat cannot erase loss: the adapter must report a verified
resynchronization after the gap, or complete a fresh attachment. Cumulative
loss counts remain visible after recovery; recovered current coverage does not
prove the missing interval was observed. Old health samples cannot acknowledge
newer loss, and callbacks from a previous attachment are rejected.

Variable observation evidence strings are capped at 16 KiB in total: kind,
result, raw path, native event ID, payload keys/values and namespace keys all
count. Existing per-field limits and the 32-entry map caps also apply. Fixed
numeric/time fields, bounded supervisor-generated provenance and Go map
overhead are separate. At the default depth, each queue holds at most 2 MiB
of logical evidence string bytes plus that bounded overhead; the maximum 32
sources plus shared queue have a 66 MiB logical string budget. An oversized
observation is rejected before queue cloning, increments rejected/loss counts
and disarms coverage until verified resynchronization or fresh attachment.

Status preserves poll and event mechanisms separately for each objective,
including unhealthy or disagreeing alternatives. A successful poll never
satisfies an event-time requirement. Scope must include the target store and
process/object event coverage requires a running observation consumer and a
fresh, complete independently reconciled identity graph for the target/store.
Podman binding alone does not establish attribution readiness. Built-in event
adapters remain unavailable, so their event requirements are still unmet.
Poll coverage instead requires a fresh, complete target scan with PID/start-time
checks and live membership evidence. Prepare checks live coverage and strict bind rechecks it after
launch. Findings and action decisions remain separate from source health.

### Data contracts

The versioned socket API has `prepare`, `bind`, `status`, `reprobe`, `reset`
and `unfreeze`. `prepare` includes the spec, exact rendered argv, renderer
version, Podman invocation options, store identity and requested coverage.
Its response includes an expiring launch ID, effective policy, coverage
decision and missing requirements. `bind` includes that launch ID and full
container ID.
The daemon recomputes the digest, inspects the ID, and returns either a bound
target key or a precise rejection. Rejections never quietly turn a strict
launch into local-only monitoring. `status` is read-only; `reset` and
`unfreeze` require stronger authorization than registration.

```go
type TargetKey struct {
    BootID, StoreID, ContainerID, LaunchID string
    StartedAt time.Time
}

type Observation struct {
    ID, Source, SourceEventID, Kind string // SourceEventID may be empty
    SeenAt, SourceTime time.Time
    PID int // zero when unavailable
    PIDStartTicks, CgroupID uint64 // zero when unavailable
    ParentPID int // optional fork evidence, independently corroborated
    ParentStartTicks uint64
    NamespaceIDs map[string]uint64
    Result string // attempted, denied, succeeded, or observed state
    RawPath string
    ObjectDevice, ObjectInode uint64 // zero when not resolved
    Payload map[string]string
}

type Attribution struct {
    TargetRef, StoreID string // only set for an unambiguous match
    Confidence string // matched, ambiguous, unknown
    Candidates []string // bounded alternatives, never action authority
    CandidateCount int
    Evidence []string
    Migrated bool
}
```

The source never invents a target ID. The supervisor stamps source name,
daemon-run ID, attachment session, ingress sequence and receive time; the
resulting ingress ID stays unique across restarts. Adapters may supply native
event IDs and raw evidence, but cannot override provenance or attribution.
`Observation` retains its raw evidence
and source sequence so a late process scan can improve attribution, but only
the attributed record enters a target's correlation window. Unknown events
remain host alerts and can be revisited within a bounded retention period.
Findings have stable rule IDs, target key, source, observation IDs, coverage
state, and the evidence used to assign severity. Policy uses event time for
ordering and a bounded monotonic receive-time window for expiry; wall-clock
jumps must not reorder incidents. Duplicate source records are deduplicated
by source ID plus a native event ID when one exists. Otherwise assign a
unique ingress ID and preserve each record; the same object can be accessed
repeatedly.

### Target lifecycle and scheduling

`prepared -> binding -> monitoring -> stopped -> finalized` is the normal
lifecycle. Incident state is orthogonal: monitoring continues while an
incident is open or after an action. An expired `prepared` launch is
abandoned. A bind failure is recorded as `unbound`, with no action authority.
Client disconnect does not change `monitoring`. Podman exit moves a target to
`stopped` only after a final inspect and evidence flush. Restart replays the
journal, inspects every live bound ID in its authorized store, and marks
unverified identity as `uncertain` with no action authority. Interrupted bind
attempts appear as `unbound`; restart does not silently rearm an incident. A
reused name or a new container ID is a new target.

The daemon runs one source instance per host mechanism, not per container.
Each source writes to a bounded ingress queue; a full queue increments a
source-specific lost counter and changes coverage immediately. Never block a
kernel callback on the collector. Fanotify permission responses use their own
bounded deadline path and configured failure policy; they cannot wait for the
general event queue. Registry and policy transitions are serialized per
target; slow Podman inspection and remote I/O run in bounded workers.
Schedule one poll per target at its spec interval, coalesce overdue passes,
and bound inspect/proc time. A slow target must not stall other targets or
heartbeats. Each pass reports the number of tasks found, tasks unreadable,
scan duration, and the last successful scan time.

`verify.Verifier` now owns reusable checks without target state. A separate
`verify.Record` belongs to each target incarnation and serializes its passes.
The monitor creates a fresh record per run; `sady verify` creates a one-shot
record and retains its inspect and init boundary checks while also scanning
other attributable tasks. No reusable verifier carries a mutable baseline.

The daemon persists the prepared policy with the binding and journals the
first observed init PID/start ticks and mount/UID mapping capture before
publishing it. Compaction and restart preserve that capture. Its trust is
`post_start_observation`, with a timestamp: it detects later drift and cannot
certify what happened before capture. A PID reused after capture makes the
scan incomplete and its process facts are discarded. Old journal bindings
without a prepared policy remain reconciled but report polling unavailable;
the daemon does not reconstruct policy from a rootless store's claims.

The poll source probes a real host proc identity, starts four workers, and
coalesces overdue passes in a scheduler that rotates targets every 250 ms.
Each tick that reserves workers captures one immutable proc census for that
batch. Identities, cgroups, child links and a sorted cgroup path index are
shared across its target scans; each target reads only its candidate tasks.
The identity consumer also requests a shared census every three seconds as a
backstop when no target batch is due, including before the first registration.
Capture has a separate three-second budget. A census expires three seconds
after completion (at most six seconds from the start of a bounded capture).
Both scan entry and completion check expiry; an expired census discards task
facts, reports staleness, and cannot advance successful coverage. Live identity,
cgroup and lineage rechecks still run against every shared snapshot.
There is no per-target backlog or goroutine. Store inspection has the same
ten-second deadline as other store calls, and each proc scan has a three-second
context budget, checked between bounded kernel reads and census operations.
The proc budget is cooperative: an in-flight kernel read must return before
cancellation can be observed. Proc files are capped at 1 MiB, the census at
32,768 task IDs, and observed facts at 1,024 tasks / 16 MiB per scan. Hitting a
limit reports an incomplete scan, never successful coverage. Slow inspection
and probing run outside the registry lock; status stays available.

The census includes threads via `/proc/<pid>/task`. Membership requires exact
non-root cgroup controller paths or their subtrees, plus init-anchored live
parent relationships whose PID/start ticks are rechecked around observation.
Task PID/start ticks and cgroup are checked before and after field reads; an
unstable task is unreadable and its facts are discarded. Namespace comparisons,
credentials, UID mapping and mount drift checks run for every observed task.
These checks cover a live snapshot. The separate identity graph retains known
PID/start-time identities after reparenting or cgroup migration; a migrated task
is ambiguous and potentially uncontained. A task that exits or crosses a
boundary before either a scan or corroborated event observes it can be missed.

`status.targets[].snapshot` reports task count, attributable unreadable count,
unreadable census entries, census start/capture/expiry timestamps and reason,
census timeout/staleness, duration, timeout, completeness, identity validation,
last successful scan and baseline capture provenance. Last success advances
only on a complete pass; partial reads and timeouts retain the previous value.
A stopped scheduler, stale scan or uncertain target removes poll coverage.
Successful polling cannot satisfy event-time requirements. Target findings are
logged, while the control socket carries bounded counts and worst severity.
Polling submits verified critical candidates to the durable decision path.
The separate executor performs and verifies actions under host policy.

`boundary.uid_mapping` aggregates drift into one High finding per scan with
a task count and up to eight PID/start-time samples. A legitimate nested user
namespace (`unshare -U`) can change this mapping; this check alone does not prove
escape. Setting `monitor.action_severity: high` with a breach action includes
this finding and can terminate that workload. The default Critical threshold
does not act on mapping drift alone. Lineage walks have a census-sized hop
limit even if PPID hints form a cycle.

### Implemented observation attribution

`internal/daemon/identity` consumes the supervisor's raw observations without
an action API. It independently reads host PID/start ticks, cgroup membership
and namespace inodes, checking identity and membership around those reads.
Validated init roots use the journaled PID/start-time anchor, host boot ID and
bound cgroup path. Cgroup v2 membership can match a target; shared or overlapping
target groups, v1 cross-hierarchy membership and a known task leaving its group
are ambiguous. A host-root cgroup cannot establish target coverage. A cgroup
path, namespace, UID, audit `auid` or parent relationship alone cannot match.
Supplied cgroup IDs and namespace IDs must agree with measured host objects;
event adapters must validate their cgroup-ID semantics before claiming coverage.

Fork claims require the independently read current parent identity and matching
target membership. Exec refreshes verified facts; exit retains an exact known
identity for up to thirty seconds. Unobserved rapid exits stay unknown. PID
reuse rejects current attribution to the old identity; bounded historical
events require an explicit event timestamp. Dropped fork events can be repaired
by a later census, but the graph does not reconstruct an unobserved lifetime.

Graph reconciliation runs alongside target field scans with a separate
three-second cooperative budget. Its queue retains only the latest pending
shared census. Coverage requires a complete, fresh census and independently
verified roots; graph freshness expires ten seconds after census capture.
Source loss clears readiness, and a census begun before that loss cannot
restore it. Source health still requires its own verified recovery. On daemon
restart the in-memory graph and history start empty, while durable target
anchors survive. Client disconnect does not reset daemon tracking.

The graph bounds retained identities at 32,768 and roots at 256. Attribution
summaries retain at most eight candidate references with the full candidate
count. Unknown raw observations are revisited for up to thirty seconds, with
limits of 128 records and 1 MiB of evidence. Status reports graph health and
per-target readiness/potentially uncontained task counts; only root receives
the latest 128 host observation summaries. Operation evidence and migration
records retain full raw provenance and attribution in local logs. Routine
fork/exec/exit logs are sampled as described below. Configured remote delivery
retains operation, migration and uncertain observation evidence independently
of logging; ordinary matched lifecycle traffic is represented by heartbeat
attribution counters. Unknown observations remain host alerts, never invented target
events or containment decisions.

### Implemented rule evaluation

`internal/daemon/evaluate` is an I/O-free reducer separate from `verify.Input`.
The service feeds attributed observations and snapshot reports into it. Target
status includes recent finding summaries, evidence IDs, gap/duplicate/drop
counts and retained record count. Full evidence is logged locally; candidate
evidence is also journaled before its incident is published. Status omits raw
candidate evidence. Idle coverage checks run every five seconds so a quiet
source or expired scan still produces an explicit degraded finding.

Stable rule IDs include `event.operation`, `event.denial`,
`event.denied_setns`, `event.denial_burst`, `boundary.host_namespace`,
`boundary.host_object`, `canary.access` and `canary.unverified`.
`coverage.identity`, `coverage.source`, `coverage.scan`, `coverage.namespace`,
`coverage.host_namespace_reference`, `coverage.event_time`,
`coverage.event_fields`, `coverage.evidence` and
`coverage.capacity` describe missing evidence. Gaps are high-severity findings,
never a clean pass or escape proof. Findings are emitted on entry into a gap,
and again only after verified recovery and a later relapse. Repeated degraded
observations increase the gap count without adding findings or warnings.
`active_gaps` preserves each current reason, onset and last observation time
independently of the sixteen-entry finding history. Healthy coverage checks
clear the corresponding live gap.

Operations preserve attempted, denied, succeeded or observed results. Four
ordered denials from the same PID/start-time and source/run/session/loss
generation within five seconds produce a denial-burst finding. Duplicates
cannot contribute twice, and coverage loss clears event correlation history.
Verified mount-drift snapshots can contribute context to a later independently
confirmed host namespace finding. Ordinary mount, unshare, setns and denial
records never gain automatic action authority through correlation.

Event namespace candidates require current, independently measured task and
host namespace inodes, current identity readiness and a healthy source whose
measured capability covers namespace changes. The service rereads PID 1's
namespace reference every five seconds; all six compared namespace IDs must
be present, and the reference expires after fifteen seconds. A partial, failed
or stale reference produces a gap and disarms event namespace nomination.
Reference capture/expiry times accompany candidate evidence.
Raw payload flags cannot supply
that proof. Snapshot candidates require a fresh complete scan, verified target
identity, direct measured cgroup membership and equal task/host namespace
objects. Lineage membership alone cannot nominate. Host network sharing is a
high finding, and namespaces explicitly allowed by policy cannot nominate.
Successful or observed canary access can nominate only with an independently
resolved device/inode, source/target binding and proof that the canary is absent
from the target. The registry supplies a five-second mount-view proof lease,
measured before the kernel event. Critical nomination additionally requires
the emitting source's event-time capability and a kernel timestamp within that
lease. Fanotify dequeue timestamps and inotify records do not satisfy it.
Raw paths and claimed host-only flags are insufficient. Successful writes to independently resolved protected host
objects produce findings but have no automatic-action rule in this slice.

Receive-time retention is thirty seconds, with five-second event-time ordering;
backward wall-clock changes cannot extend an expired receive window. Limits
are 256 target states plus host gaps, 128 records/target, 128 KiB/record,
1 MiB/target, 8 MiB total, 65,536 deduplication hashes and four contributors.
Snapshot reduction processes at most 64 findings, highest severity first.
Limit exhaustion emits a coverage gap. Native source IDs deduplicate by source
plus native ID; otherwise distinct supervisor ingress IDs remain distinct.

Observe-only incidents use the `candidate` phase and `log` action. One active candidate per
immutable target/rule limits journal writes; the latch survives compaction and
restart. Reset clears the latch, but replay of the same evidence cannot rearm
it. Target deletion/retention pruning removes correlation state and latches;
replay rebuilds latches only for retained matching target incarnations.
Fresh verified evidence may create a new candidate. The reducer performs no
I/O or actions. The consumer persists eligible decisions as `pending` intents
for the separate executor; see verified containment below.

### Implemented verified containment

Host `interdict.action` defaults to `log` in the example configuration. Opt-in
`freeze` or `kill` requires `require_confirmed_identity: true`, a rule in
`auto_rules`, and a reducer-nominated matched critical incident for
`boundary.host_namespace` or `canary.access`. High findings (including host
network sharing and denied egress), syscall attempts, denials and coverage gaps
never nominate actions. A durable nonzero init PID/start-tick anchor from the
target's host scan is also required. Missing anchors leave a log-only candidate;
an operator must resolve the gap and reset before new evidence can rearm it.

An eligible decision fsyncs its exact target key, rule, complete candidate
evidence, action and host init anchor before becoming visible to the executor.
Its target is reported `untrusted` while any non-reset freeze/kill decision
exists. A target-wide action latch prevents a second rule from arming another
action. One worker per configured store reads pending work from the journaled
registry; coalesced wake hints and a one-second ticker avoid an event queue.
Action, reset and unfreeze share a per-store gate. Each action attempt has a
four-second total deadline, including gate acquisition and all engine calls;
each inspect and action command also retains the daemon's store deadline. No engine call holds the
registry lock or runs on the attribution consumer. Gate contention defers
pending work; an attempted but unverified result becomes terminal `uncertain`.

The pending index holds at most 256 executable intents across stores; workers
copy/sort only their store's pending IDs rather than scanning historical
incidents on each tick. Incident transitions publish the pending index only
after fsync. Result/reset removes pending work, while constant-time target
action-latch lookup continues to mark a verified or uncertain decision
untrusted until reset. A target-to-incident index supports reset, unfreeze and
target deletion without searching unrelated history. Replay rebuilds all
indexes from durable state; indexes themselves are not an additional journal.

Incident admission is bounded to 1,024 retained records. Pending intents
(including legacy/manual intents without an executor candidate) and all
incidents for retained non-finalized targets are protected from eviction,
including completed decisions and reset guards. For finalized/deleted targets,
non-pending history retains at most the newest 256 records globally for seven
days from the latest incident update or retirement. Retirement uses the target's
finalization time when available, otherwise its recorded deletion time; deleting
an already-expired finalized target does not restart the clock. Legacy deletion
records without a timestamp use the last known incident time. Reset updates the
history clock, so a recent operator reset is retained like a recent result.
UTC wall-clock progress supplies the age bound; a backward clock adjustment may
delay expiry, but count limits still apply.

Pruning runs during periodic/startup reconciliation and compaction checks, and
before new incident admission. An `incident_delete` record fsyncs before an
incident or its indexes are removed; snapshots omit the pruned state. Active
decisions and pending work are never evicted to admit a new one. Capacity
exhaustion rejects new intents with a structured log error; existing results
and resets remain writable. Resetting an active target retains its replay guard
and therefore does not free its incident slot: finalize obsolete bindings to
make their history eligible for retention. Recovery of a legacy journal with
more protected records/pending intents than these limits refuses startup and
preserves the journal for operator reconciliation instead of dropping decisions.
Each candidate retains the existing bounded evidence/frame budget; the count
limits do not make full raw evidence suitable for unlimited local archival.

Before acting, the executor re-inspects the full 64-digit ID in the configured
store and compares host boot, launch ID, start time, labels, recorded command,
init PID and exact cgroup path. It reads host PID/start ticks around cgroup
measurement, rejects root/noncanonical paths, excludes cgroups containing host
init or the daemon, and rechecks engine identity immediately before the ID
command. It never follows a container name or writes a store-supplied host
cgroup path. This implementation uses **engine pause by ID** for `freeze` and
engine SIGKILL by ID for `kill`; it installs no extra egress-cut rule and has no
direct cgroup v2 kill or v1 freezer backend. A topology/runtime unable to pause
reports uncertainty. Existing optional nft enforcement retains its own rules
and lease checks.

Command acknowledgement alone cannot verify an action. A fresh inspection
must show the same incarnation paused (or unpaused for operator `unfreeze`),
with the anchored host init and controller membership still matching. Kill
verification requires an exited/stopped engine state and absence/reuse of the
anchored host init. An unreadable init remains uncertainty. Polling for the
requested state is bounded by the same four-second deadline. Lost command
replies may still verify through readback; a timeout never implies success.
On restart, only already-persisted pending intents retry, subject to the current
host policy and immutable identity checks. The executor first tests the desired
state so a crash after the side effect does not issue a second command. Completed,
uncertain, log-only and reset incidents never automatically rearm.

Results record verification method/state/error, whether the state was already
applied, attribution readiness, known potentially uncontained task count and
remaining uncertainty. `verified` means the requested **engine state**, subject
to that store's trust boundary. A rootless store owner can falsify engine
readback; its result explicitly retains this limitation and is not an independent
host freezer proof. [Podman kill](https://docs.podman.io/en/latest/markdown/podman-kill.1.html)
signals the main process; exit cannot prove every descendant stopped. Neither
pause nor kill covers already-migrated or unobserved tasks, and no escaped host
PID is automatically signalled. Every outcome retains an explicit statement
that escape containment is not guaranteed. [Podman pause](https://docs.podman.io/en/latest/markdown/podman-pause.1.html)
and the [kernel cgroup semantics](https://docs.kernel.org/admin-guide/cgroup-v2.html)
describe these mechanism boundaries.

Root-only `unfreeze --target <exact-target-key>` persists a separate operator
intent using the latest recorded freeze anchor and verifies unpause by ID.
It preserves the breach latch; `reset` clears decisions but does not unpause.
Both serialize with an executing action. If the daemon/state is unavailable,
an operator can inspect the full container ID in the configured Podman store
and use `podman --remote --url unix://<configured-socket> unpause <full-ID>`
after checking its launch/start identity. A paused workload stays paused if
the daemon exits. Live rootful/rootless pause/kill and restart behavior remain
part of the disposable-host validation matrix in `sady-pgiq`/`sady-cwad`.

### Host user-namespace decision

Initial user-namespace inode equality is deliberately excluded from the event
namespace comparison, `CheckHostNamespaceLeak`, and snapshot nomination. The
policy's `private_namespaces` covers PID/IPC/cgroup isolation; `non_root_user`
requires a nonzero UID, not a private user namespace. Harden leaves an empty
`userns_mode` to engine configuration and permits explicit `host` when
`non_root_user` is false. Rootful workloads can therefore legally share PID 1's
user namespace while using nonzero UIDs, dropped capabilities and private
mount/PID namespaces. A blanket Critical rule would nominate legitimate
workloads; interpreting an omitted engine mode as an explicit prohibition
would also contradict existing launch policy.

Rootless Podman always uses UID remapping, including its `host` mode, so that
mode name does not establish membership in PID 1's initial user namespace.
Host proc namespace inode comparisons can distinguish this mapping from the
initial namespace without relying on Podman metadata. [Podman's user and
userns documentation](https://docs.podman.io/en/latest/markdown/podman-run.1.html#userns-mode)
describes these mappings and the defaults. Linux permits normal user-namespace
`setns` only into a descendant; joining an ancestor initial user namespace
from a private child is not a normal successful operation. See
[setns(2)](https://man7.org/linux/man-pages/man2/setns.2.html).

This exclusion is a detection limit: a kernel exploit or other compromise
that changes user-namespace membership without also changing a checked
namespace or giving the task host effective UID 0 has no dedicated boundary
nomination. `isolation.userns` remains an engine-configuration finding,
`boundary.credentials` checks measured host-root credentials, and UID-map
drift remains a separate finding; none substitutes for that missing rule.
A future rule requires explicit private-userns intent with verified launch
semantics or a trusted private baseline, and consistent rootful/rootless
handling. The current post-start baseline cannot prove pre-launch isolation.

### Attribution burst limits

The serial consumer preserves lifecycle ordering and amortizes parent reads
across fork bursts. Independently measured facts for a host PID/start-time
pair expire after 100 ms; hits never renew that expiry and always recheck the
live PID/start time and parent PID. Generic `operation` observations can reuse
facts only when a supplied cgroup ID agrees with the measured object. Complete
exec/exit events with all seven namespace IDs can use that same fixed lease;
each hit still verifies the live incarnation, and any contradiction forces a
full read. Sparse lifecycle events and explicit boundary transitions force
full reads. New fork children are always independently read; the parent
uses the same bounded cache. Facts that expire before attribution is committed
are refreshed once outside the graph lock; continued stalls remain unknown.
Attribution includes `facts_at` and `facts_valid_until`, and
status exposes cache hit/miss counts. An unreported membership/namespace change
can remain unseen within this 100 ms sampling interval; cached facts grant no
containment authority.

Full graph pruning runs at most once a second; expiry checks at attribution
and unknown-event retry remain exact. Alert insertion and replacement use a
bounded indexed ring. Root status copies only its latest 128 detached summaries
and never scans the process graph to collect alerts.

Each source/session logs up to twenty detailed routine lifecycle observations
per one-second window, spaced at least 50 ms apart so an initial batch of slow
log writes cannot stall the consumer. Summaries include source/run/session, first/last ingress
IDs and sequences, receive timestamps, total suppressed count and confidence
counts. Uncertain lifecycle summaries are warnings. Summaries flush during
idle periods or shutdown; source changes cannot merge sessions. All observations
still reach attribution before logging, and full operation/object evidence and
migration records remain unsampled. Finding correlation and remote evidence
delivery consume observations directly, independent of log sampling. The
collector omits routine matched lifecycle records to preserve burst throughput;
identity counters in heartbeats account for them.

The synthetic regression target is 5,000 distinct fork observations/sec for
two seconds (10,000 new task identities), with the default 128-slot ingress and
128-slot downstream queues. The fixture adds a 15 us namespace-read cost and
a slow log handler; it asserts no ingress drops, healthy scoped coverage,
amortized parent reads and complete sampled/summary accounting. On a Ryzen 7
PRO 5850U it processes approximately 5,000 events/sec with 21 full parent reads
and 40 detailed lifecycle samples; the same burst passes race instrumentation.
The production kernel adapter has a second replay test with 10,000 distinct
forks plus exec/exit records: 30,000 records in about two seconds, with its real
binary decoder, namespace-capable source, attribution and rule evaluation.
Every child is independently measured once; complete exec/exit records borrow
that measurement without renewing its expiry. This 15,000 records/sec performance
gate runs without race instrumentation; the baseline 5,000 events/sec test and
the sensor concurrency tests also run under the race detector.
Replay measures userspace throughput, not the privileged kernel producer.
Beyond the bounded capacity, source
overflow and identity/history limits remain explicit loss/degraded states.

### Implemented kernel and Falco adapters

The source catalog now registers the native adapter and optional Falco reader.
Both submit observations through the shared evaluator and durable decision
path; action ownership remains with the daemon for bound targets.

#### Native kernel source

The embedded CO-RE object supports Linux x86_64 with host cgroup v2, readable
BTF and usable BPF tracing privileges. Probe checks inputs; loading and every
attachment must actually succeed. Fork/exec/exit tracepoints, syscall entry and
return, `security_file_open` entry and `vfs_open` return form one attachment session.
Start and health checks exercise a safe held child, a `getpid` return, and
opening a private watched inode. PID/start ticks, parent incarnation, cgroup
object ID and namespace IDs are compared with independent host proc facts
before coverage is healthy. A missing hook, incompatible layout, lockdown
restriction or failed witness leaves coverage unavailable or degraded.

Records capture task start boottime in the kernel and convert to x86_64
USER_HZ ticks; later proc reads never fill a missing event incarnation.
Syscall task IDs are host TIDs. Process births record the parent group leader's
incarnation from the child's actual parent, including `CLONE_PARENT`, matching
proc PPID semantics; thread births are omitted. The PID
namespace is the task's active namespace, rather than its namespace for future
children. Fork cgroup evidence comes from the child, including clone-into-cgroup
cases. Late exit events can retain only incarnation evidence. Native timestamps
are mapped from boottime using a measured clock sample. The proc stat clock
semantics are described in [the kernel implementation](https://github.com/torvalds/linux/blob/master/fs/proc/array.c).

The syscall subset includes `setns`, `unshare`, mount operations, `pivot_root`,
device creation, module/kexec operations, `ptrace`, `process_vm_writev`, `bpf`,
and `perf_event_open`; the complete table lives in `kernel/decode.go`.
EPERM/EACCES returns become denial evidence; other failed operations remain
attempts with their return code. Seccomp decisions preceding syscall entry,
other architectures, ia32/x32, arbitrary filesystem I/O, credentials and network
coverage are excluded. Observed compat ABI traffic explicitly disarms this
native session instead of interpreting its syscall numbers as x86_64.
This includes `int 0x80` from a 64-bit code segment: the kernel's `TS_COMPAT`
flag, code selector and x32 syscall bit determine the ABI.
Compat entries have a separate counter and diagnostic from ring/evidence loss,
but both disarm the entire native source, including process/namespace coverage.
On mixed-ABI hosts, a resident 32-bit process can keep this source unavailable.
Reprobe cannot restore coverage while compat traffic continues. Stop or isolate
that workload from this monitored host before reprobe; supported multi-ABI
decoding is not implemented. A session stays degraded after compat traffic ends
until a new attachment passes its witnesses.
Short-lived tasks that cannot be independently corroborated remain unknown.

A trusted object registry can atomically replace up to 1,024 device/inode
watches through `SetObjects`; reprobe retains the watch set. A separate single
inode map holds the temporary health witness. Security-hook entry reports an
attempt; a zero return from `vfs_open` reports a completed VFS open on the
resolved object with event-time task/cgroup/namespace facts. The independent
canary registry classifies its own objects and supplies host-only proof.
This does not assert a successful read, write, or delivery of an fd to userspace.
Atomic-open/filesystem paths bypassing `vfs_open`, inherited or passed fds, and
arbitrary I/O remain excluded from native completed-open coverage. Each native
attachment, including both object hooks, must pass its own private-file witness.
See [the kernel VFS open implementation](https://github.com/torvalds/linux/blob/master/fs/open.c).

The ring holds 4 MiB, pending selected syscalls are bounded to 32,768 threads,
and the liveness window retains 128 fixed witness records selected through a
bounded two-incarnation probe set; unrelated host traffic cannot evict the witness.
The probe thread and held child are independently measured by PID/start time
and cgroup. Classification waits across child creation and measurement, so
early fork/exec records cannot escape before the child's identity is known.
Only that child's lifecycle, the probe's `getpid`, and its private inode attempt/completion
stay internal; they produce no identity findings or collector events. Other
children and tasks in the same cgroup remain observable. PID reuse and other
watched objects do not match these private identities.
Per-CPU counters account for
ring reservation failures, unreadable evidence, pending-map failures and
unsupported ABI traffic. Decoder and downstream rejection also count as loss.
Counters are checked every 100 ms while reading and during health checks, with
immediate `source.loss` notification on a detected change. A fresh witness does
not erase a gap; operator reprobe is required.

Builds require Go 1.25 and use Cilium eBPF v0.22, including support for the newer
BTF header layout. Regeneration uses clang 23.1.3 with the BPF target:
`go generate ./internal/daemon/sensor/kernel`. The compiled ELF is checked in;
deployment does not require clang. See the [upstream BTF change](https://github.com/cilium/ebpf/pull/2042).
`TestNativeELFMatchesSource` regenerates into a temporary directory and compares
both ELF and Go bindings byte for byte. It runs automatically when this compiler
is present; require it as a build gate (missing/wrong compiler fails) with:

```sh
SADY_TEST_BPF_GENERATION=1 go test ./internal/daemon/sensor/kernel \
  -run TestNativeELFMatchesSource -count=1
```

The generator version is pinned in `go.mod`; bpf2go normalizes debug source paths
and omits compiler-identification metadata. After an intentional compiler or
generator upgrade, regenerate, update the compiler pin in the test and docs,
and run this gate before committing the new artifacts.

The unprivileged tests validate binary fields, loss gates, host BTF relocations
and replay throughput. The live attachment/burst test is opt-in and requires
clang for its harmless `int 0x80` regression fixture. It verifies 10,000 safe
syscall returns without loss, then checks that compat traffic disarms coverage:

```sh
go test -c -o /tmp/sady-kernel.test ./internal/daemon/sensor/kernel
sudo env SADY_TEST_BPF=1 /tmp/sady-kernel.test \
  -test.run TestNativePrivilegedAttachmentAndSyscallBurst -test.v
```

This session verified relocations on Linux 7.2.7 and the 30,000-record replay.
It could not execute the privileged attachment test: the process lacks BPF
capabilities and passwordless sudo. The runtime admission checks remain
mandatory on every deployment.

#### Supplemental Falco JSON

Set `sources.falco_json` to a host Falco JSON output file. The file and every
ancestor must be root-owned, unwritable by other users and symlink-free.
The adapter reads new newline-delimited records after subscription, verifies
Falco 0.42–0.45 kernel metrics and an actual safe open event, and reports
filtered alerts without event-time, denial or attribution capabilities.
There is no generic gRPC or Tetragon adapter.

The documented envelope uses `hostname`, `source`, `rule`, `time` and
`output_fields`. Required syscall output fields are `proc.pid`, `proc.pid.ts`,
`evt.type` and numeric `evt.rawres`; `fd.name` remains a raw path. Deprecated
`evt.dir` is optional. Falco's process start field is epoch nanoseconds, so this
adapter leaves PID start ticks, cgroup, namespaces and resolved object IDs
unknown. It cannot promote those alerts into target action evidence. See
[supported fields](https://falco.org/docs/reference/rules/supported-fields/) and
[direction deprecation](https://falco.org/blog/falco-0-42-0/).

Enable JSON output, unbuffered file output and one-second metric snapshots;
append the required syscall fields to the configured rules. An example Falco
configuration excerpt is in `examples/falco-output.yaml`, and its safe witness
rule is in `examples/falco-witness.yaml`. The operator installs these alongside
the existing Falco policy. Sady never rewrites that policy. See Falco's
[output configuration](https://github.com/falcosecurity/falco/blob/master/falco.yaml)
and [metrics contract](https://falco.org/docs/concepts/metrics/).
The one-second metrics interval is required for this adapter configuration:
health expires after ten seconds, so a ten-second interval sits at the expiry
boundary and can make health flap. Set `metrics.interval: 1s`; do not retain
the upstream default when enabling this feed. Falco 0.42 and 0.45 actually
default to one hour, which cannot meet this freshness contract; see the
[versioned configuration](https://github.com/falcosecurity/falco/blob/0.45.0/falco.yaml#L1144).

Health requires a fresh snapshot of `scap.n_drops`,
`falco.outputs_queue_num_drops`, engine/version and process/host boot timestamps.
Both source and receive timestamps expire after ten seconds. Counter increases,
reset/restart, malformed schema, hostname mismatch, oversized 32 KiB frames,
replacement or truncation disarm the source. A 256-byte append boundary detects
copytruncate even if the file has already grown past the previous offset.
Each drain is capped at 1 MiB; shutdown cannot be starved by an event storm.
Rotation needs an explicit reprobe. Parser/schema fixtures run here; a live
Falco installation was not available for end-to-end verification.

### Implemented audit ingestion

The daemon subscribes to Linux `NETLINK_AUDIT` multicast read group 1. It never
registers itself as auditd, replaces auditd's PID, enables disabled audit, resets
lost counters, or changes backlog/rate/failure settings. Datagram sender port 0
is required; truncation, partial headers, overrun and malformed denial records
are visibility gaps. The receive socket requests a 1 MiB buffer (subject to the
host limit); datagrams are capped at 64 KiB / 256 messages and records at 8,970
bytes. Rule dumps are capped at 2 MiB / 2,048 rules.

The probe requires `CAP_AUDIT_READ` for multicast, `CAP_AUDIT_CONTROL` for
status/rule queries, and `CAP_AUDIT_WRITE` for a harmless nonce witness. The
kernel control interface also requires initial user/PID namespaces. Start
requires a fresh userspace message to return through the actual kernel
multicast channel. Its kernel-supplied PID, random nonce and timestamp
are checked; userspace audit messages stay internal and cannot become denial
proof. A successful bind or userspace ACK alone cannot admit the feed. Missing
capabilities, disabled audit or a policy filtering out the witness leave it
unavailable. See the [kernel audit control implementation](https://github.com/torvalds/linux/blob/master/kernel/audit.c)
and [audit ABI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/audit.h).

Status reports enabled/immutable state, auditd PID, lost/backlog counters,
backlog limit, rate limit and failure mode. Every health check queries these
and the ordered rule-set fingerprint. The harmless type-1100 USER witness runs
at attachment and then once per 15 minutes on a healthy session, rather than
on every five-second health tick: about 96 periodic records per day, plus
attachments/reprobes. Auditd may persist those records in the operator's audit
trail. Status includes `witness_at`, `witness_age` and `witness_max_age`;
intervening health checks prove current control-plane/counter health, while
multicast delivery proof can be up to 15 minutes old. A silently stalled feed
can therefore take that long plus the next health tick and two-second witness
deadline to detect. A successful counter query does not renew delivery proof.

USER witnesses share host audit delivery and rate limits. A successful ACK
does not prove the record survived rate limiting, backlog pressure or USER/
exclude filters. A failed/expired witness degrades the session with its
reported `rate_limit` and an instruction to inspect `auditctl -s` lost/backlog/
rate-limit state and USER/exclude rules before reprobe. Sady does not relax
operator policy, reset counters, or retry witnesses every five seconds once
degraded. Review audit capacity and filtering with the operator; the lower
witness cadence does not establish that the stream is lossless. See
[auditctl rate-limit and failure semantics](https://man7.org/linux/man-pages/man8/auditctl.8.html).

Lost increases or reset, backlog
saturation, policy changes, receive overflow, timestamp delay beyond ten
seconds, malformed evidence and downstream rejection disarm the session.
`source.loss` notifications report detected gaps; periodic status sampling is
the counter backstop. Reprobe is required after operator review. A new witness
cannot erase a known gap. Multicast is best effort: these counters and overflow
signals do not establish a complete audit stream.

The parser handles permission-denied syscall returns, seccomp action codes,
AppArmor `DENIED` records and SELinux AVC denials. Seccomp `LOG`, `ALLOW`,
`TRACE` and `USER_NOTIF` do not by themselves establish a blocked syscall;
SELinux permissive denials are notices rather than enforced denials. Granted
records are ignored. Seccomp/LSM records only exist when host and workload
policy log those decisions; unlogged decisions remain invisible.

Architecture tags always select their own syscall numbers. Selected operations
are named for x86_64, ia32, x32, arm64 and ARM compat; other architectures and
unknown numbers retain numeric evidence. Native numbering is never guessed
from the host or from a login UID. Kernel audit records lack start ticks,
cgroup identity and namespace/object proof: this implementation leaves those
fields unknown, including for short-lived or reused PIDs. The identity resolver
and rule reducer therefore record an explicit attribution gap and never infer
a target or escape from audit `pid`, `uid`, `auid` or raw paths. The audit
adapter advertises no attributable event-time or denial capability and cannot
satisfy strict launch requirements. Future correlation would need independent
incarnation evidence; a later proc read cannot fabricate event-time evidence.

With `sources.audit_manage: false`, subscription and probes perform no rule
mutations. With explicit manage mode on a mutable supported host, four
`always,exit` rules append selected namespace/mount/module/device/ptrace/BPF
operations returning EPERM or EACCES, separated by native and compat audit
architecture. Managed hosts are x86_64/ia32 and arm64/ARM; x32 syscall numbers
exceed the ordinary audit rule bitmap, so x32 syscall rule coverage is excluded
even though existing seccomp records can be decoded. There are no `auid`
exemptions, PID/UID-only target filters, or fictitious cgroup audit fields. The
manager refuses immutable/disabled audit and operator `never`/exclude rules;
it does not remove or weaken them. It detects concurrent changes to unowned
rules before admitting the session. See [auditctl architecture and rule semantics](https://man7.org/linux/man-pages/man8/auditctl.8.html)
and the [kernel syscall-filter bounds](https://github.com/torvalds/linux/blob/master/kernel/auditsc.c).

Each session uses a random `sady_` key followed by 20 lowercase hex characters,
reported in attachment evidence. That generated-key format combined with the
exact sady syscall-rule template is reserved for sady management. Exact
candidate rules are tracked before sending, including uncertain/lost ACKs.
Cleanup deletes only exact listed candidates owned by this session. Rollback
failure is visible, retains the candidates for retry and prevents a second
session from starting.

After the daemon's state-directory flock is acquired, explicit manage-mode
startup also acquires a nonblocking host-wide flock on `/run/sady-audit.lock`.
This regular, single-link, root-owned mode-0600 file lives in a trusted `/run`
directory and is never unlinked by the daemon. The host-wide lock prevents
different state directories from sweeping each other's live rules. It is held
through the entire managed session and any failed rollback, and process exit
releases it. All sady managers must share the host `/run` mount and this lock;
flock is advisory and does not coordinate operator auditctl writes. See
[flock lifetime and advisory semantics](https://man7.org/linux/man-pages/man2/flock.2.html).

Before installing a new session's rules or admitting the feed, startup removes
crash-stranded rules only when both their generated session key and their
complete rule bytes match sady's supported templates. It verifies that the
remaining operator rule fingerprint is unchanged. A failed sweep refuses
attachment and can be retried; immutable/disabled audit and operator `never`
rules remain refusal conditions. Observe mode neither locks nor sweeps.
Operator keys such as `sady_operator`, arbitrary `sady_*` keys, and rules with
modified templates are preserved. Such rules still need operator inspection;
never use a global delete or treat the prefix alone as ownership. Owned path
watches and audit-to-native incarnation correlation are not implemented.

Every native control request has its own socket and a two-second deadline;
the reader polls in 50 ms cancellation intervals. The lifecycle gate honors
caller deadlines, and cleanup joins the reader before closing its fd.
Parser, rule-ownership, partial-install/rollback, unknown-attribution, policy
change, loss and deadline fixtures pass here. Live audit admission remains
unverified in this unprivileged session and is tracked with the other live
adapter checks. A disposable host can run the non-managing smoke test:

```sh
go test -c -o /tmp/sady-audit.test ./internal/daemon/sensor/audit
sudo env SADY_TEST_AUDIT=1 /tmp/sady-audit.test \
  -test.run TestNativeAuditMulticastWitness -test.v
```

This sends harmless userspace witnesses but does not install rules. Live
managed-rule and real denial/loss validation also needs a disposable host;
the smoke test alone does not count as that validation.

### Implemented host canaries

`canary.enabled` creates one empty, root-owned mode-0600 random file per
configured host directory, inside a dedicated root-owned mode-0700
`sady-canaries` directory. At most 16 directories are supported. Creation uses
`openat2` with no symlink/magic-link traversal, exclusive creation and held
directory/file descriptors; directory ownership, modes, file size, single-link
count and device/inode identity are checked. Supported local filesystems are
ext4, XFS, btrfs, tmpfs and overlay. Files contain no credentials. The daemon
requires host PID/mount namespaces and root ownership. See
[openat2 resolution guarantees](https://man7.org/linux/man-pages/man2/openat2.2.html).

Each private directory is flocked for the session. Startup removes only
canonical random `sady-canary-` plus 32 lowercase hex files with the expected
empty/root-owned/mode-0600/single-link shape, left after abrupt exit. Other
files remain untouched. Directory sweeps are capped at 256 entries; an
overfull/unsafe directory refuses admission. Ordinary cleanup unlinks only
matching owned inodes, preserving replacements. The private directory itself
is retained to preserve its lock inode. Administrators must reserve it for
sady and share the same host directories between instances.

Default `mode: notify` tries fanotify with event object fds and kernel PIDFDs,
then falls back to inotify. Start and healthy checks open a private watched
object and require actual delivery; successful initialization alone does not
admit the source. PIDFD liveness/PID and proc start ticks are checked before
fanotify process attribution. Exited/reused or missing identities stay unknown.
Fanotify provides no kernel event timestamp here, so it cannot nominate an
automatic action. Inotify provides no initiating PID and advertises no
attribution capability. Native object watches provide a separate fallback
with event-time attempted/completed-open evidence. Audit records still lack
incarnation proof; audit-only evidence cannot supply a canary candidate.
Witness traffic is suppressed using measured daemon incarnations and owned
objects; other host administrators remain host observations without an
invented target. See [fanotify event and permission semantics](https://man7.org/linux/man-pages/man7/fanotify.7.html).

`mode: permission` is explicit opt-in and requires usable `CAP_SYS_ADMIN`,
fanotify permission groups and PIDFD reporting. It never silently falls back
to notification mode. `permission_action: allow|deny` controls access to these
private files for all callers, including administrators; the daemon's own
witness is allowed. Permission records describe attempted/denied opens,
never completed success. Default `response_deadline: 50ms` accepts 1..100ms.
All permission replies in a dequeued batch precede object stat/proc reads,
attribution and reporting, and share the original dequeue deadline. Expiry or
write failure applies `failure_policy: allow|deny`, records a sticky gap and
closes an unusable group. The deadline measures userspace handling after
dequeue; kernel queueing and scheduler delay are not a hard real-time bound.
Closing the group or losing the process releases outstanding requests with
allow semantics in the kernel. Thus `failure_policy: deny` is a live userspace
fallback, not surviving fail-closed enforcement. Another privileged permission
listener can also delay opens. Denial must be live-tested before relying on it.

`rotate_every` defaults to 24h; `retain_for` defaults to 1h and must be shorter
than rotation. Watch sets retain the previous generation until expiry, with
at most two generations/32 objects. Updates install the new fanotify/inotify
and native inode watch sets before retiring old objects. Failed updates retain
ownership for cleanup and disarm proof. Rename, deletion, replacement, hard
links, changed permissions/contents, watcher overflow/exit, missed witnesses
and downstream rejection produce explicit sticky loss; reprobe creates a new
session. Old events cannot recover proof after the object retires.

An independently anchored target snapshot refreshes `target.canary` status.
Absence checks compare device IDs and filesystem mount roots, including bind
aliases at different paths and single-file mounts. A target sharing host
procfs is rejected because proc root/fd aliases could expose host files.
The init incarnation, mount namespace and bounded mountinfo table are checked
before and after the measurement. A file at a different pathname or a raw
ENOENT alone never supplies proof. Proof is a sampled five-second lease over
the verified init mount view, refreshed by complete snapshot scans; it is not
a universal scan of all future namespace changes. Transient mounts, proxy
filesystems/helpers and fd passing remain limitations. Stale/incomplete or
visible views explicitly withhold per-target canary coverage. New objects
after rotation require new view measurements. Proof must precede the native
event and match its source/target. Consumer `Known`/`Proof` calls use bounded
five-millisecond contexts, an immutable object/retention index and immediate
loss invalidation. They do no filesystem re-stat and do not wait for lifecycle
or measurement work. Proof is withheld briefly if cache publication contends;
it never waits for the publication mutex. Full object/directory integrity
checks remain on health and mount-view refresh paths, with the existing
five-second lease limiting stale proof.

The latest measurement outcome remains visible in status. A transient
mountinfo read, incarnation or mount-stability failure does not renew proof,
but preserves previously sound, unexpired leases for events inside their
original windows. Repeated failed attempts do not consume the bounded proof
history. Detected registry mutation/unavailability or watcher loss immediately
disarms lookup and clears leases; rotation and shutdown clear them too.
A stable measurement showing the canary visible through target mounts or host
procfs contradicts absence and clears that target's prior leases.
Canary candidates enter the shared host-policy decision path; only fresh
independently attributed successful/observed accesses can nominate an action.

Creation, alias exclusion, identity changes, rotation/retention, watcher loss,
response ordering/deadline fallback and action-proof gates have regression
tests. Privileged mount-view and real fanotify denial/native completed-open
validation remain tracked in the live-host bean. On a disposable host:

```sh
go test -c -o /tmp/sady-canary.test ./internal/daemon/sensor/canary
sudo env SADY_TEST_CANARY=1 /tmp/sady-canary.test \
  -test.run '^TestNativeCanaryPermissionOnLiveHost$' -test.v
```

This creates private temporary files, allows its own witness, denies a child
open and cleans up. It does not validate all mount modes or native BPF coverage.

### Implemented network observation and rules

`sources.nft_manage` defaults to false. Observe mode installs no rules. When
`conntrack` is available, the daemon records a bounded original-tuple flow
count and up to eight examples matching a target's measured IP addresses.
This is supplemental context: address reuse, spoofing, zones and NAT can
make the join ambiguous. It supplies neither packet attribution coverage nor
evidence that a denied connection was attempted. An absent tool, failed or
oversized dump remains visible as a flow-context gap. DNS is never resolved
while compiling policy. Flow snapshots use a separate 200ms budget and do
not enter the denied-packet queue.

Managed mode requires root in host namespaces, `CAP_NET_ADMIN`,
`CAP_NET_RAW`, `CAP_SYS_ADMIN`, and trusted `nft`, `ip`, and `nsenter`
executables. The first implementation supports a rootful target with exactly
one reciprocal host veth peer and loopback. Measurement pins the network
namespace, checks the host init PID/start ticks before and after the reads,
and verifies both interface indices, peer relation, MAC and addresses.
Another bound target sharing its namespace or interface makes both ambiguous.
Host/shared namespaces, extra interfaces, non-veth paths, and rootless stores
cannot arm policy or packet attribution.

Rootless `pasta` and `slirp4netns` can originate host traffic through a helper
or another namespace. A helper UID/process or a common translated source IP
does not establish exclusive target packet ownership. Status names this gap,
including the inspected network mode. No helper-wide rule is installed. Live
rootless mapping investigations remain part of the adapter validation matrix;
the current implementation deliberately offers no positive rootless claim.

The host-wide `/run/sady-network.lock` serializes managing daemons. Each target
gets an unpredictable `sady_net_<20 hex digits>` netdev table with an ingress
chain on its measured host veth peer. Transactions use nft JSON, without a
shell, flushing unrelated tables, or changing operator policies. Every
measurement compares the full kernel table against the compiled plan;
only object handles and anonymous counter values are ignored. Added rules,
sets, changed verdicts, devices, hooks, priorities and named counters cause a
gap. Deletion names the original installation handle, preserving a table
that replaced it under the same name. Changed owned tables require operator
reconciliation rather than deleting the change. Failed cleanup keeps the
management lock and prevents a new adapter session from claiming recovery.

`allowed_egress` accepts numeric IPs/CIDRs, `tcp://IP:port`,
`udp://IP:port`, `internet`, and `dns`. DNS exceptions require explicit numeric
`network.dns` servers and permit TCP/UDP port 53 to those servers; they do not
configure the workload resolver. `internet` conservatively excludes every
allocation in the [IANA IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/)
and [IPv6 special-purpose registries](https://www.iana.org/assignments/iana-ipv6-special-registry/),
including globally reachable anycast/services, deprecated ORCHID, Teredo and
6to4, benchmarking, translation and documentation ranges. The registry
snapshot was checked on 2026-10-14 (registry revision 2025-10-09). Multicast
and legacy IPv4-compatible IPv6 space are also excluded. IPv6 internet
destinations must be within `2000::/3` after exclusions. This category is not
a continuously updated unallocated-address/BGP filter. Numeric exceptions
can explicitly authorize special-purpose and LAN destinations; `dns` can
authorize a configured special-purpose resolver. `disallow_host_access` drops destinations
currently assigned to any host interface before evaluating these exceptions;
this also blocks a host gateway resolver. Remaining packets are logged and
dropped. ARP and IPv6 neighbor solicitation/advertisement with hop limit 255
are the explicit bootstrap exceptions. Other L2 encapsulations/VLAN traffic
follow the default drop. This is a destination policy, without an implicit
established-flow or inbound-service response exception.

`allowed_egress_enforced` becomes true only after exact rule readback, a
fresh peer-to-host NFLOG witness, and a second matching identity measurement.
The witness is an Ethernet IPv4/UDP packet to a reserved benchmark address,
matched by a dedicated early terminal drop rule; it never reaches routing,
ARP, DNS or a service. Witnesses stay inside the adapter and produce no
attribution, finding or collector evidence. The lease lasts 15 seconds and
is renewed by target scans; in-flight checks keep an existing valid lease
until a contradiction or failure invalidates it. An independent expiry worker
withdraws stale claims, removes unchanged owned tables for targets no longer
scanned, and prunes their cache. A stopped target is disarmed in its status
immediately and its rule is removed by explicit cleanup or lease expiry.

NFLOG uses an exclusively bound random group without replacing an operator's
protocol logger/group. The kernel input interface, timestamp, prefix and
sequence accompany each bounded packet header. The service independently
joins the interface and private rule tag to its current immutable target,
with a 5ms consumer context and no external reads or lifecycle wait. A
verified drop reports `network.denied_egress` at High severity with
`matched_packet` confidence. It supplies no PID or task incarnation and
cannot nominate containment. Conntrack context cannot produce this finding.
An overflow, malformed record, missed sequence, reader exit or downstream
queue loss disarms packet attribution until source reprobe. Enforcement and
the log listener are reported separately; installed rules can continue
dropping while observation is degraded. No claim covers packets redirected
before the ingress hook, another network path, or tasks already outside the
target's measured namespace.

All tool calls and target refreshes have bounded contexts (two seconds),
command output is capped at 2 MiB, the target cache at 256, rules at 128
destination entries, and flow windows at 128. Expiry selects at most four
installed tables per pass in rotating target order. Each removal has its own
fresh two-second I/O budget after gate acquisition; an earlier failure cannot
consume a later table's deadline. The lifecycle gate is released between
removals, with at most 100ms spent waiting to acquire it for expiry. Contention
defers cleanup without inventing a table failure; failed tables remain for
retry with their own table-specific diagnostic. A pass can spend up to eight
seconds on removal I/O, while stale claims are withdrawn immediately even if
the bounded cleanup backlog takes further passes.

Target refreshes, table changes and lifecycle work share one gate. Increasing
the four snapshot workers does not parallelize network `nsenter`/`nft` work.
The two-second refresh deadline includes waiting for that gate. Plan capacity
using the measured refresh duration multiplied by the number of managed
targets, plus snapshot/poll scheduling and expiry work; the resulting revisit
interval needs margin below the 15-second lease. Observe `checked_at`,
`valid_until`, coverage gaps and cleanup reasons under realistic load. A gate
timeout preserves an existing lease until its original expiry and cannot
renew it. Longer poll intervals or more workers cannot extend the lease.
If managed target count or slow host tools exhaust that margin, reduce the
number of managed targets or improve host measurement capacity. A parallel
or batched refresh implementation requires a separate ownership review;
the current implementation reports stale coverage rather than extending
unverified enforcement claims.

If a process crashes, generated
tables may survive. A new managing session refuses existing `sady_net_`
tables and names them for operator reconciliation; it never sweeps based on
a prefix alone. Inspect those tables on a disposable/maintenance host and
remove only the confirmed old installation before reprobe. Rule installation
does not block launch: a target's first post-start scan establishes network
coverage, and status exposes that initial gap.

Regression tests cover numeric policy and port exceptions, host/LAN/metadata
denials, rootless/shared exclusions, rule drift, bounded lookup, lease expiry,
rollback, NFLOG loss/malformed headers and original conntrack tuples. A native
fixture verifies compilation, readback and native NFLOG dropped packets in
an isolated user/network namespace. Live Podman topology, supported kernels/nft versions, firewall
ordering, rootless helpers and sustained packet bursts remain in the live
validation bean. On a disposable privileged host:

```sh
go test -c -o /tmp/sady-network.test ./internal/daemon/sensor/network
sudo env SADY_TEST_NETWORK=1 /tmp/sady-network.test \
  -test.run '^TestNativeNetworkOnLiveHost$' -test.v
```

The fixture creates its own veth, namespace and tables. A second terminal
guard prevents its packets from reaching host routing even if the tested
policy fails. For the rule transaction/readback fixture without host root:

```sh
SADY_TEST_HOST_NETNS="$(readlink /proc/self/ns/net)" \
  unshare --user --map-root-user --net env SADY_TEST_NETWORK_POLICY=1 \
  /tmp/sady-network.test -test.run '^TestNativePolicyInIsolatedNamespace$' -test.v
```

The implementation follows the [nftables command and hook contract](https://netfilter.org/projects/nftables/manpage.html),
[NFLOG interface](https://netfilter.org/projects/libnetfilter_log/doxygen/html/index.html),
and [veth peer model](https://man7.org/linux/man-pages/man4/veth.4.html).

### Durability, coverage and decisions

The registry and collector outbox use framed, checksummed journals, replaying
complete records after a crash. Identity bindings, incident intents, action
results and remote acknowledgement cursors are fsynced. Ordinary remote
evidence is batched within the bounds described below. An exhausted spool
remains an explicit evidence-loss state while the authoritative local journal
continues to gate decisions.

The current registry journal syncs every prepare, bind attempt, verified bind,
lifecycle transition, binding failure, incident intent/result and operator
reset before publishing the corresponding state. Both the length header and
payload have checksums. `state.lock` holds the process lock across atomic
journal replacement. The configured state directory must belong to the daemon
user and deny all group/other permissions (normally mode `0700`); state files
are private regular files (mode `0600`). Existing directories with broader
permissions are rejected rather than silently changed.

After another 8 MiB of journal growth, the periodic worker writes and syncs a
complete snapshot, atomically replaces the journal and syncs the directory.
An unpublished replacement is ignored after a crash. The snapshot preserves
live targets, unexpired prepares, binds still awaiting inspection, recent
finalized targets, the last 1,024 binding failures and all incident decisions,
including operator resets. The growth threshold is added to the snapshot
size, so a large live registry does not trigger compaction on every tick.
Incident history and live registry size remain part of the retained state;
8 MiB is a compaction interval, not a maximum journal size.

### Implemented collector delivery

`collector.url` enables version 1 JSON receipts over HTTPS. `token_file` must be
a clean absolute path to a private regular file owned by the daemon user
(normally `0600`). It contains an operator-issued bearer credential of at
least 32 non-whitespace characters; symlinks and exposed files are rejected.
`ca_file` optionally supplies PEM roots; otherwise TLS uses the system trust
store. TLS verification is mandatory, TLS 1.2 is the minimum, redirects are
rejected, and each complete HTTP operation has a five-second deadline. An
empty URL disables the collector. Enabled configurations need a heartbeat of
at least one second and a spool of at least 64 KiB.

The outbox lives under `state_dir/collector`, with separate private
`metadata/state.journal` and `events/state.journal` files. Its random host ID
is persistent across daemon and host restarts. Boot identity stays attached
to each event. Sequence numbers increase across boots: the next sequence is
reserved and fsynced before event frames are written, so a torn suffix cannot
reuse it. A checksum failure refuses startup; an incomplete suffix is discarded
and reported. Startup also adds a `recovery_loss` epoch after an unclean close,
since the count of unsynced ordinary records is unknown. This is a possible-loss
marker, separate from the exact `dropped` admission count. Failed batches also
persist a loss epoch even if storage subsequently recovers.

Registry changes first fsync their authoritative local record, then attempt
the synchronous outbox append before publication. Identity bindings, incident
candidates/intents, action results and resets therefore precede any future
executor side effect. Recovered registry snapshots enter the outbox at startup,
including when delivery is first enabled. Remote rejection cannot prevent a
locally journaled containment decision; spool faults and losses stay visible.
Collector delivery shares durable decisions with the verified executor; remote
delivery failure cannot block a locally journaled action.

Snapshots, findings and operation, migration or uncertain observations use a
separate memory queue. Admission never waits for network or fsync. The writer
flushes every 250 ms, with a maximum of 128 records or 4 MiB waiting unsynced;
disk stalls can extend that time window. An abrupt crash can lose that queue,
which the recovery epoch reports. Routine matched fork/exec/exit observations
are accounted for in heartbeat identity counters rather than individually
spooled. Critical appends first drain the queue. Individual payloads are limited
to 768 KiB and durable pending records to 4,096. Overflow counts rejected records
without overwriting unacknowledged evidence.

`max_spool_bytes` bounds journal data, including the temporary replacement
files used during compaction. Half the budget after two 4 KiB metadata reserves
is available to the data journal; the other half permits atomic replacement.
Filesystem metadata and lock files are outside this byte accounting. Data
compaction discards only acknowledged prefixes and amortizes copying as ACKs
arrive. The configured bound is independent of registry retention. Reducing it
below recovered data size refuses startup rather than deleting evidence.

The sender replays one unacknowledged record at a time, preserving order across
outage, restart and boot changes. Each request contains `version`, `event`
(`host_id`, `boot_id`, `sequence`, `kind`, `at`, `payload`), `sent_at`, `dropped`,
`recovery_loss`, `loss_generation`, `backlog` and `lease_millis`. HTTP 200 must
return a JSON ACK with exactly matching `version`, `host_id`, `boot_id`,
`sequence`, `loss_generation` and `lease_millis`. ACK bodies are capped at
16 KiB. The cursor is fsynced before reclaiming evidence. Duplicate ACKs are
idempotent; mismatched or skipped ACKs leave the head pending. Network failures
retry after one second. Neither a successful connection nor an ordinary record
ACK establishes heartbeat coverage.

Heartbeats capture source health/scope/loss, target scan and evaluation status,
journal health, identity counters and collector status. Their `captured_at`,
`expires_at` and `lease_millis` define an expiry exactly three configured
heartbeat intervals after capture. Oversized or unencodable health is replaced
by an explicit omission notice and increments the dropped count. Backlogged
heartbeats retain their original expiry. A fresh authenticated ACK, a running
worker, a non-full healthy spool and acknowledgement of the latest loss
generation are required for remote-delivery coverage. Expiry, new loss and
writer faults immediately disarm that coverage, independent of the supervisor
health polling interval. Status exposes `collector.host_id`, backlog and bytes,
queued records, full/error state, dropped/recovery counters, loss generation,
sequence/ACK cursors and heartbeat expiry. Counters remain historical after
recovery; coverage recovery proves the collector received the loss report.

#### Independent receipt and deadman component

`internal/daemon/collector.Receiver` implements the collector-side contract;
there is no standalone collector CLI in this slice. Host it in a separate
process/machine with persistent storage, an HTTPS server and independent alert
dispatch. `OpenReceiver(dir, 3*heartbeat, authorize)` opens its receipt journal;
`BearerHosts` binds each credential to exactly one daemon `collector.host_id`.
`Enroll(hostID)` persists an initial collector-owned deadline even for a host
that never connects. Serve the receiver as an HTTPS POST handler and run
`Watch(ctx, interval, notify)` on the collector to dispatch expiry, evidence
loss and backlog transitions. These operations are performed by the collector
operator; pre-connection enrollment and alert dispatch are independent of the
monitored daemon. A first valid receipt also creates a tracked host, with no
live deadline until a fresh heartbeat arrives.
TLS termination must leave the handler's request TLS state trustworthy.

The receiver limits requests to 1 MiB, checks host authorization and the exact
lease contract, and fsyncs a receipt before ACK. It deduplicates by
`(host_id, boot_id, sequence)` plus an evidence digest; changed duplicate evidence
and sequence reuse under a different boot are rejected. Deduplication and
enrollment deadlines survive receiver restart. A duplicate receipt may update
new loss metadata durably but never renews a heartbeat. Old replayed heartbeats
also cannot renew a deadline. Fresh heartbeat expiry derives from capture,
not delivery time, and captures over one second ahead of the receiver clock
are rejected. The expiry contract assumes NTP or equivalent keeps host and
collector wall-clock offset within one second and avoids large backward clock
steps. A host clock ahead by the accepted offset delays expiry by up to one
second; a clock behind shortens the usable lease. This is an absolute wall-clock
deadline preserved across collector restart, not a clock-independent proof of
daemon liveness. Allow for network latency and the collector's watch scheduling
interval when sizing the three-heartbeat lease.

`Watch` alerts on transitions, including silence after daemon death; repeated
notification/escalation policy belongs to its independent dispatch callback.
Source-health evidence is retained in the bounded recent receipt window for
collector analysis. The receiver owns retention of its internal state:

| Retained state | Limit |
| --- | --- |
| Hosts, including enrollment-only hosts | 4,096 |
| Latest state per host, including the last accepted receipt digest | 4 KiB of framed journal data |
| Recent full receipts per host | 64 records and 4 MiB of framed data |
| Recent full receipts across all hosts | 4,096 records and 32 MiB of framed data |
| Growth after a compacted snapshot | 8 MiB, checked before appending |

The oldest receipts are evicted when either the per-host or fleet-wide count
or byte limit is crossed. `seen` is pruned with that same window; retention
uses arrival order/count/bytes rather than wall-clock age. Each host keeps its
latest sequence, deadline, loss counters and last accepted boot/sequence/digest
independently of receipt-window eviction. The sender permits one unacknowledged
head at a time, so this last digest preserves its lost-ACK retry even after a
long outage or heavy traffic from other hosts. Older duplicates need a retained
receipt; once pruned, the persistent sequence high-water mark rejects them.
Changed evidence or reuse under another boot is rejected in both cases.
Eviction does not erase historical loss counters or renew heartbeat deadlines.

The receiver atomically compacts to recent receipts plus the latest state for
every host before another append would exceed the growth allowance. Startup
also prunes and compacts, migrating older unbounded journals. A compacted
snapshot contains at most 48 MiB, the active journal at most 56 MiB, and old
journal plus temporary replacement at most 104 MiB. These are framed-byte
bounds excluding filesystem metadata and the lock file. A host contributes at
most 4 MiB plus 4 KiB to the retained snapshot; the 8 MiB growth allowance is
shared across hosts. Requests are capped at 1 MiB, payloads at 768 KiB and
host/boot/kind identifiers at 256 bytes without NUL; a proposed latest host
snapshot exceeding 4 KiB is rejected before persistence. Existing legacy
journals can already exceed the new limits and need space for their first
replacement. Compaction or append failure, including disk-full, returns 503
without publishing or ACKing the new state. Already durable duplicate receipts
remain idempotently acknowledgeable. Full receipts age out intentionally;
long-term audit archival and storage provisioning are operator responsibilities.
The daemon's local spool has its separate fixed bound above.

One receiver mutex serializes all hosts through journal fsync and compaction.
New receipts, enrollment and new loss metadata each require a sync before ACK;
there is no parallel writer or group commit. Their sustained throughput is
therefore bounded by roughly one transition per fsync latency, with encoding,
disk bandwidth and periodic compaction reducing it further. Exact duplicate
retries need no new sync. Compaction also delays request handling and the local
watcher's state read; overload can produce sender timeouts, backlog and expiry
alerts even when transport is reachable. Size the fleet's aggregate heartbeat
and evidence rate for this writer, or deploy independent receiver instances
with hosts assigned to one owner each. The sender's five-second call deadline
and loss/backlog reporting still apply under overload.

Tests cover authenticated outage/replay, daemon and receiver restart,
duplicate/invalid ACKs, stale heartbeat replay, never-connected enrollment,
independent expiry, queue/disk isolation, full spool, durable loss recovery,
count/byte pruning, automatic compaction, legacy migration and storage failure
without publishing an ACK.

Coverage is a separate state vector per target and objective (event-time
namespace changes, denial attempts, canary attribution, egress attempts,
polling, action reachability, remote delivery). It is calculated from active
sources, their scope, drops, the last successful probe, and target network/
cgroup mode. A source failure changes coverage even when no target event is
seen. The decision engine consumes both the finding and coverage vector:
rules that require event-time identity are disarmed if identity or source
health is unknown. Missing coverage generates a finding and can refuse new
strict launches, but never proves that an existing target escaped.

On an auto-action candidate, the evaluator writes an incident intent with
the exact target key, rule, evidence IDs, and proposed action. The executor
re-inspects the container ID, verifies start time and current cgroup before
touching it, performs the configured action, verifies the result, and journals
success or uncertainty. A retry reuses the incident ID. This separates a
policy decision from an OS side effect and prevents name reuse or duplicate
events from redirecting or repeating an action.

## 8. Implementation and acceptance

Refactor the existing monitor pass so the daemon and `sady run` share snapshot
checks. Add an event reducer, source health registry, launch registry, process
identity tracker, collector, and action executor as separate interfaces. The
daemon's implementation phases are:

1. Registration, reconciliation, all-task polling, coverage report and
   collector heartbeat. Confirm the launch gap and rootless Podman identity.
2. Audit/denial ingest and canaries with reliable attribution; observe only.
3. Tested eBPF or external-sensor adapter, loss accounting, and host network
   telemetry. Enable rule sequences only with evidence from real traces.
4. Opt-in freeze and network cut, with action verification and restart tests.

Acceptance tests must show: an observed child task joining a host namespace;
an attempted but denied `setns`; a successful canary access with reliable
task attribution; inotify alone *not* auto-acting; a task migrating out of its
cgroup being reported as potentially uncontained; audit and eBPF drops
changing coverage; host namespace exceptions for an intentionally shared net
namespace; Podman name reuse not redirecting an action; daemon/client restart
reconciliation; collector outage and recovery preserving sequence order; and
no auto-action for a single `mount`, `unshare`, or denial. Run the tests on
rootful and rootless Podman hosts where each mechanism is available; report
unsupported cases as skipped with the capability reason.

### Kernel/API references

- [cgroup v2 freeze, kill and migration semantics](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [audit rule fields and syscall filtering](https://man7.org/linux/man-pages/man8/auditctl.8.html)
- [fanotify permission and privilege limits](https://man7.org/linux/man-pages/man2/fanotify_init.2.html)
- [cgroup v1 release agent semantics](https://docs.kernel.org/admin-guide/cgroup-v1/cgroups.html)
- [cgroup v1 freezer behavior](https://docs.kernel.org/admin-guide/cgroup-v1/freezer-subsystem.html)
- [capabilities in user namespaces](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
