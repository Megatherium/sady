# Daemon validation evidence

The daemon epic remains open. A successful foreground workflow validates the
scenarios listed below; it does not certify containment or complete the
rootful/rootless deployment matrix. Release acceptance is tracked by
`sady-cwad`, with privileged adapter scenarios in `sady-pgiq`.

## Reproduce the foreground workflow

Use a disposable Linux host with Podman and Go. The test requires an already
available Alpine image; it does not intentionally pull one. The optional
`SADY_TEST_IMAGE` must provide `sleep` with Alpine-compatible arguments.

```sh
podman image inspect docker.io/library/alpine:3.20
SADY_TEST_DAEMON=1 go test -tags integration ./integration \
  -run '^TestLiveDaemonPodmanRecovery$' -v -count=1 -timeout=3m
```

The test builds the production executable, starts a private Podman API Unix
socket, and uses real prepare/run/bind/status requests. It starts a TLS collector
with the production durable receiver, a private per-test credential bound to the
outbox host ID, and an explicit test CA. It creates uniquely named containers,
private temporary state, and private service processes, then cleans them up.
Existing containers and services are not stopped. Audit rule management,
nftables management and host canaries are disabled in this workflow.

The store kind follows the effective UID: rootless for an ordinary user and
rootful for UID 0. Running the test as root can activate privileged sensor
probes, so use a disposable host. Repeat the workflow separately for each
store kind. A user-owned foreground daemon is useful for control and recovery
testing but does not provide the privileged daemon's intended host visibility.
The packaged service with a root daemon inspecting rootless stores needs its
own run using [the operator runbook](operations.md).

## Recorded host: 2026-10-15

Fedora Linux 44, x86_64, kernel `7.2.8-200.fc44.x86_64`, Podman `5.8.7`,
crun `1.28`, systemd cgroup manager, overlay storage and pasta networking.
Podman reports cgroup v2; procfs also exposes a `net_cls` v1 membership.
The test and foreground daemon ran as UID 1000 with no effective capabilities.
Passwordless sudo was unavailable. These results are specific to this host and
engine version; they do not establish compatibility with other recorded
`CreateCommand` formats.

| Scenario | Rootless engine, user daemon | Privileged daemon / rootful engine |
| --- | --- | --- |
| Real prepare, launch and immutable-ID bind, including recorded argv | Pass | Skipped: root session unavailable |
| Protocol v1 refusal and root-only operator authorization via real peer credentials | Pass for v1 and nonroot rejection | Root/operator and socket-group cases pending |
| Strict continuous-event requirement refused before a container is created | Pass | Pending |
| SIGTERM stop/start and SIGKILL replay with stale socket replacement | Pass; target key and outbox identity/cursor retained, crash loss reported | Pending |
| HTTP 503 collector outage, independent heartbeat expiry and bounded spool exhaustion | Pass; remote-required prepare refused, loss acknowledged on recovery | Pending |
| Engine pause retained across daemon stop/start | Pass after paused-state decoding fix | Pending |
| Verified freeze retry suppression and unfreeze | Skipped: delegated init cgroup differs from engine scope; `sady-z3ap` | Pending |
| Name reused while daemon is down | Pass; original full-ID binding stays `uncertain`, replacement is not adopted | Pending |
| Packaged systemd unit and root-owned installation | Skipped: no privileged service activation | Pending |

The collector outage is injected at a real TLS HTTP endpoint; the receiver
continues running independently of the daemon subprocess. The test checks an
expired heartbeat lease specifically: existing loss/backlog alerts cannot
substitute for deadman expiry. Spool exhaustion uses real prepare records and
the minimum 64 KiB spool, then verifies retained loss counters and acknowledged
loss generation after delivery resumes. It does not simulate disk I/O failure
or a remote alert delivery system.

### Host mechanism matrix

| Mechanism | Result on recorded host | Meaning |
| --- | --- | --- |
| Poll worker | Active | Worker health only; target proc/identity gaps remain visible and do not establish complete host coverage |
| Collector | Delivery and recovery exercised | Acknowledgement and deadman evidence; no event-time or action attribution capability |
| Native eBPF | Skipped | Missing CAP_BPF/CAP_PERFMON or CAP_SYS_ADMIN; attachment and burst capture untested |
| Kernel BTF relocations | Pass | All seven programs relocate against this host's readable BTF; no attachment claim |
| Audit | Skipped | Missing CAP_AUDIT_READ, CAP_AUDIT_CONTROL and CAP_AUDIT_WRITE |
| Falco | Skipped | No configured live JSON feed; Falco executable unavailable |
| Host network adapter | Skipped | Cannot verify the host network namespace from this unprivileged session; management disabled |
| nftables policy in isolated user/network namespaces | Pass | Real isolated veth/NFLOG/readback policy test only; no host Podman packet-coverage claim |
| Host canaries / permission handling | Skipped | Disabled in this foreground workflow; privileged disposable-host validation required |

Additional commands used for the two available kernel checks:

```sh
go test ./internal/daemon/sensor/kernel \
  -run '^TestNativeRecordABIAndHostCORERelocations$' -v -count=1
go test -c -o /tmp/sady-network-validation.test ./internal/daemon/sensor/network
SADY_TEST_HOST_NETNS="$(readlink /proc/self/ns/net)" \
  unshare --user --map-root-user --net env SADY_TEST_NETWORK_POLICY=1 \
  /tmp/sady-network-validation.test \
  -test.run '^TestNativePolicyInIsolatedNamespace$' -test.v -test.timeout=30s
```

### Containment findings

Real Podman pause readback sets `Running=false, Paused=true`. The engine adapter
now preserves a paused container as live, with `Paused` still set, so the daemon
retains its PID/cgroup identity checks and monitoring phase during restart.
This fixes `sady-bb3o` and removes a blocker to paused-state action readback.

On this host, Podman's engine cgroup is `.../libpod-<full-ID>.scope`, while
procfs places init in `.../libpod-<full-ID>.scope/container`. The containment
guard requires an exact init cgroup and refuses this topology. Verified
freeze/unfreeze remains unsupported here, tracked by `sady-z3ap`. The integration
test explicitly skips that action subtest with both measured paths; it does
not relax the production guard. An operator-applied pause surviving restart
does not prove critical nomination, durable automatic action intent, or an
independent host freezer result. Use the runbook's full-ID out-of-band unpause
procedure when daemon recovery is unavailable.

## Outstanding release scenarios

Child entry into a host namespace, real denied `setns`, attributable canary
access, cgroup migration, native sensor loss, audit policy changes and live
Falco rotation/counter changes require the disposable privileged host runs in
`sady-cwad` and `sady-pgiq`. Proving that single mount/unshare/denial or
inotify-only evidence cannot act still needs those live event paths; the
existing deterministic reducer/action tests are separate evidence.

Critical automatic nomination, durable intent before a real action, crash
windows around pause/kill, escaped-task uncertainty, packaged systemd
stop/start/restart, socket-group access, and the root daemon plus rootless
store trust boundary remain release gates. Record each unsupported mechanism
as skipped with a concrete reason, and record unexpected failures as failures.
Neither a passing workflow nor a skipped mechanism completes the epic.
