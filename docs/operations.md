# Host daemon operations

The system service runs the same `sady` executable as the workload CLI. This
runbook installs an observe-only service; enable canaries, managed rules or
containment only after checking their host-specific coverage. Live Podman and
privileged sensor validation is tracked separately in `sady-cwad`/`sady-pgiq`.

## Install and authorize

Build as an ordinary user using Go 1.25 or newer. Install from a reviewed source
tree as root. Do not execute a privileged daemon from a workload user's checkout
or a user-writable Go/mise bin directory.

```sh
make build
sudo groupadd --system --force sady
sudo make install
```

`make install DESTDIR=/absolute/staging/path` stages the layout without starting
a service or creating accounts. A live root install puts the binary in
`/usr/local/bin/sady` (root-owned, `0755`), the unit in
`/usr/local/lib/systemd/system/sady.service`, and documentation in
`/usr/local/share/doc/sady`. It creates `/etc/sady` with `0750` permissions and
an initial `/etc/sady/daemon.yaml` with `0600` permissions. It preserves an
existing configuration on upgrades. Keep the binary, unit, configuration,
helper executables and every ancestor directory owned by root and unwritable
by workload users (including ACLs). Do not grant the `sady` group write access
to these paths or the state directory.

The initial configuration authorizes only UID 0 and the rootful Podman endpoint.
It disables canaries and host audit/nft policy writes, leaves the collector
unconfigured, and uses `interdict.action: log`. It can start with an unavailable
Podman socket, but cannot bind a workload in that store until the endpoint works.
For rootful Podman, enable the API socket explicitly:

```sh
sudo systemctl enable --now podman.socket
```

For each rootless store, its owner enables its user socket:

```sh
systemctl --user enable --now podman.socket
```

If that user service must survive logout, the host operator can enable lingering
for that account with `loginctl enable-linger <user>`. Verify the actual socket
path; `/run/user/<UID>/podman/podman.sock` is the usual rootless path. Configure
each store's immutable ID, owner UID, kind and absolute socket in the root-owned
daemon YAML. Never expose a rootful store to an ordinary UID: rootful stores
must have owner UID 0.

To authorize an ordinary user, add them to `sady`, add their numeric UID to
`allowed_users`, and add only their own rootless store. Set `socket_gid` to the
numeric GID returned by `getent group sady`. Group membership requires a new
login. The service uses `Group=sady`; systemd creates `/run/sady` as root:sady
`0750`, and the daemon creates the socket as root:sady `0660` when `socket_gid`
is configured. Without that setting, the socket is root-only `0600`.
The group grants connection access; `SO_PEERCRED` plus YAML authorization
still restricts each ordinary user to their own stores. `reprobe`, `reset` and
`unfreeze` require UID 0 even for an authorized socket-group member.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now sady.service
sudo systemctl status sady.service
sudo journalctl -u sady.service -b
sady status --store user-1000
sady coverage --store user-1000
```

`coverage` is a read-only alias of `status`, with the same JSON schema and
authorization; it includes source health and the per-target coverage vector.
Root may omit `--store` to inspect all configured stores. An ordinary user
with multiple stores must select one. Commands default to
`--socket /run/sady/daemon.sock`. A successful command means the request
succeeded; inspect the health/coverage fields to determine protection.

## Service lifecycle and privileges

The unit uses `Type=exec`, not socket activation. The daemon owns and validates
the socket, reconciles the journal before listening, and starts asynchronous
source probes. systemd's `active` state means the executable started; it is not
a readiness or coverage claim. Poll `sady status` until the socket replies,
then inspect `data.sources`, `data.journal`, `data.targets[].coverage`, and
`data.targets[].attribution`. The journal logs initial source states and changes
in state/session/loss/reason at one-second intervals, along with store trust
limits at startup. A quiet source still has a measured `last_check` in status;
event silence alone is not evidence of a gap. Rapid transient changes may only
be visible in loss counters/evidence, not each journal sample.

```sh
sudo systemctl restart sady.service  # also applies YAML changes
sudo systemctl stop sady.service
sudo systemctl start sady.service
sudo sady reprobe                   # replace source attachments; may return pending
```

There is no hot reload or `ExecReload`. Reprobe refreshes attachments, not YAML.
Inspect `data.sources[].reprobe` after an asynchronous reprobe response.
Shutdown drains requests and workers, releases owned sensor/rule resources,
and closes durable state. The unit allows 45 seconds before systemd kills a
stuck process. A forced stop is recovered as a crash; journal and outbox are
retained in `/var/lib/sady` (root-owned, `0700`). Never use `systemctl clean
--what=state` or delete that directory as routine recovery.

Stopping/restarting the observer does not stop or unpause the Podman workloads:
they belong to the engine, outside the service's process cgroup. Restart replays
the exact boot/store/container/launch/start identity and reconciles it. A missing
engine response or changed incarnation reports `uncertain`, rather than a new
clean binding. Proc attribution and sensor leases are rebuilt; a restart leaves
an observation gap. Pending durable action intents resume with independent
readback before repeating an engine operation, and terminal decisions keep
their latch until root resets them. Keep the collector deadman active during
service maintenance.

The supplied unit runs as host root because the combined observer may require
these privileges; availability must still be established by actual probes:

| Mechanism | Requirements and limits |
| --- | --- |
| Proc census / target identity | Host PID and proc view; permission to read other users' proc files and namespace/mount data. LSM and hidepid policies can still deny access. |
| Native eBPF | Linux x86_64, usable BTF/tracepoints and `CAP_BPF` + `CAP_PERFMON` (or `CAP_SYS_ADMIN`); verified attachments/witnesses required. Compat ABI coverage is separate. |
| Audit | Host `CAP_AUDIT_READ`, `CAP_AUDIT_CONTROL`, `CAP_AUDIT_WRITE`; existing audit policy, rate limits and immutable rules may prevent operation. `audit_manage` remains opt-in. |
| Canaries | Writable operator-selected host directories. Notify mode may fall back to unattributed inotify; permission mode requires `CAP_SYS_ADMIN`, fanotify permission/PIDFD support and validation. Deny mode affects administrators too. |
| Managed nft | Root-owned `nft`, `ip`, `nsenter`; host `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_ADMIN`; measured rootful veth, exclusive NFLOG group and fresh readback/witness. Rootless helpers and shared networks report gaps. |
| Freeze / kill | Access to configured Podman API, durable confirmed identity, fresh host init/cgroup corroboration and result readback. No direct cgroup writer is shipped. |

The unit sets a fixed system PATH so the root daemon does not resolve Podman
through a user's executable directory. It retains the host mount/user/PID/
network namespaces and complete proc view: `PrivateTmp`, `ProtectSystem`,
`ProtectHome`, `PrivateDevices`, `PrivateUsers`, `PrivateNetwork`, `ProtectProc`
and similar namespace changes can hide host evidence or prevent canary writes.
Do not add them as generic hardening. See the
[systemd execution documentation](https://github.com/systemd/systemd/blob/main/man/systemd.exec.xml)
for namespace implications. The unit applies `NoNewPrivileges`, SUID/SGID,
personality and realtime restrictions without removing the observer's existing
privileges. It deliberately has no blanket syscall/address-family filter or
capability bounding set: a site may narrow those after testing its selected
adapters and confirming gaps are reported. This root daemon is a trusted host
component, not a sandbox for untrusted plug-ins. SELinux/AppArmor policy may
need site-specific rules; investigate AVCs rather than disabling the LSM.

In particular, `PrivateTmp=yes` or a private tmpfs mounted over `/tmp` breaks
the packaged Falco attachment witness: `examples/falco-witness.yaml` requires
the host-visible path prefix `/tmp/sady-falco-witness-`. Keep the daemon's
temporary directory on the host `/tmp` (`TMPDIR` unset or `/tmp`), shared with
the host Falco sensor; a private temporary-file view can prevent the witness
from matching and leave Falco attachment unverified.

Rootless engine metadata remains under the store owner's control. UID mappings
or engine status alone cannot prove host isolation or host freezer state.
`data.stores[].trust` and `limitations` explain this at runtime; target coverage
and source loss remain separate measured fields. Native network enforcement
does not claim rootless helper coverage.

## Incident and frozen-target recovery

First capture root status, the exact `target_ref`, incident evidence, action
outcome, journal health and remaining escaped-task uncertainty. Resolve the
incident and verify the immutable Podman ID with the workload owner before
resuming it. Do not select a target by a reusable name or short ID.

```sh
sudo sady status --store user-1000
sudo sady unfreeze --target '<exact target_ref from status>'
sudo sady reset --target '<exact target_ref from status>'
```

Unfreeze is an explicit verified Podman unpause of the recorded freeze anchor;
it leaves the breach latch in place. Reset clears/rearms incident decisions but
does **not** unpause a container. Use them in that order only when the incident
has been resolved and new detection should be armed. An unverified action
returns a nonzero exit with structured result evidence; do not interpret command
failure as proof the target is still paused or already running. A pause/kill of
the original container cannot guarantee containment of tasks that escaped it.

If the daemon or state is unavailable, inspect and unpause directly through
the operator-configured store endpoint using the full 64-digit ID. Use the
actual configured socket if it differs from these examples.

For a rootful store, run as root through `/run/podman/podman.sock`:

```sh
sudo podman --remote --url unix:///run/podman/podman.sock inspect '<full-ID>'
sudo podman --remote --url unix:///run/podman/podman.sock unpause '<full-ID>'
sudo podman --remote --url unix:///run/podman/podman.sock inspect '<full-ID>'
```

For a rootless store owned by UID 1000, run as that owner through
`/run/user/1000/podman/podman.sock` (substitute the configured owner's UID):

```sh
podman --remote --url unix:///run/user/1000/podman/podman.sock inspect '<full-ID>'
podman --remote --url unix:///run/user/1000/podman/podman.sock unpause '<full-ID>'
podman --remote --url unix:///run/user/1000/podman/podman.sock inspect '<full-ID>'
```

Preserve the journal and spool for evidence. Direct recovery does not reset the
daemon's decision latch. On an unhealthy journal, new action decisions are
disarmed; preserve files, correct storage/permissions, restart and inspect the
timestamped `journal.recovery` warning. A corrupt complete record refuses
startup; do not truncate it to invent a clean state. A missing persisted freeze
anchor requires out-of-band recovery, rather than an unverified daemon action.

## Collector and disk budget

Deploy the independent receiver/alert dispatcher on another process/host; this
release provides `collector.Receiver` as a Go component, **no collector CLI**.
An operator must host its authenticated HTTPS handler, persistent receipt
journal and `Watch` dispatcher. Enroll the daemon's persisted `collector.host_id`
before launch, bind a unique bearer credential to that host, and keep alerts
running when the daemon is offline. `OpenReceiver(dir, 3*heartbeat, authorize)`
plus `Enroll` and `Watch` gives the documented deadman contract; simply setting
a daemon collector URL does not configure independent alerts. See the
[receiver contract](daemon.md#independent-receipt-and-deadman-component).

Create the token on the collector, then install it as a private root-owned
`0600` file under `/etc/sady`; never put it in a command argument, workload
specification or user-readable service environment. Configure `collector.url`
as HTTPS, `token_file`, optional private CA roots, `heartbeat: 10s`, and
`max_spool_bytes` (default example 1 GiB). The receiver rejects capture times
more than one second ahead; keep host/collector clocks synchronized and size
the three-heartbeat lease for latency and Watch scheduling. Exercise silence,
outage/replay, evidence-loss/backlog alerts and receiver restart before relying
on remote coverage.

The spool cap includes the temporary journal replacement during compaction,
but excludes lock/identity/metadata files. Reserve additional disk space for
the **separate** daemon state journal, its temporary compaction snapshot,
filesystem metadata and system journal logs. Spool exhaustion or lost ACKs
degrade remote delivery; they do not block a locally journaled action. Status
exposes backlog, loss and expiry. Do not remove queued evidence to silence a
gap, or lower the cap below recovered data size (startup will refuse it).
Bound system journal storage using host journald policy; logging is not the
acknowledged evidence-delivery channel.

## Upgrade and version mismatch

The current control protocol is **v2**. Upgrade CLI and daemon together; a v1
launcher retains local action ownership and is deliberately rejected by v2.
Pause new managed launches during an upgrade, install the reviewed root-owned
binary, restart the service and inspect status/coverage before resuming them.
Replacing the executable does not update an already-running daemon process.
A mismatch fails the control call, never negotiates down. Strict workloads
refuse a failed preparation; the default soft policy can fall back to local
monitoring if preparation fails. A lost/invalid bind reply is more ambiguous:
the CLI suppresses its local breach actor because the bind may already have
committed. Confirm bound identities in daemon status before recovery.

Check both socket-level v1 request rejection and a v2 client receiving a v1
response in the protocol tests. Restart/recovery and authorization tests use
deterministic store/sensor fixtures. Host systemd activation, real rootful and
rootless workloads, LSM rules and privileged source/action tests remain explicit
live-matrix checks; unavailable mechanisms must be recorded as skips.
