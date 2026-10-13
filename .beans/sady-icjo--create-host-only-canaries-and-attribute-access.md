---
# sady-icjo
title: Create host-only canaries and attribute access
status: completed
type: task
priority: normal
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-10-13T19:18:27Z
parent: sady-hhq1
blocked_by:
    - sady-zdt1
    - sady-tm2t
    - sady-1l6e
---

Create harmless root-owned canaries outside target mount views, watch their object identities, rotate with bounded old-canary retention, and emit attributable access findings. Support tested fanotify permission handling and audit/eBPF fallback.

## Acceptance
- [x] Reject symlink traversal and prove canary absence from each target mount view.
- [x] Permission listener responds within deadline under configured failure policy.
- [x] Inotify-only access remains unattributed and never auto-freezes a target.
- [x] Cover rename, deletion, rotation, host admin access and watcher loss.

## Summary of Changes

Implemented a root-owned empty-file registry in dedicated mode-0700 host directories, with no-symlink openat2 creation, unpredictable names, device/inode identity, single-link and content/mode checks, exact cleanup and directory flock ownership. Canonical empty crash-stranded files are swept under the lock; unrelated/replacement objects survive. Rotation retains at most two generations and publishes both watcher/native object sets before retiring old files.

Added fanotify PIDFD notification/permission support and an explicitly unattributed inotify fallback. Fresh private-object witnesses admit and check the reader; queue overflow, object mutation, reader exit, missed witnesses, permission failure or downstream loss stay degraded until reprobe. Permission mode is explicit opt-in, replies to all dequeued permission events before object/proc/report work, measures deadlines from dequeue and applies the configured fallback. Process/group death releases outstanding requests with kernel allow semantics; no surviving fail-closed enforcement is claimed.

Added a witnessed native fexit/vfs_open completion hook alongside security_file_open attempt evidence. Regenerated embedded ELF/bindings with the installed clang 23.1.3 and updated the drift-check pin. All seven native attachments must pass independent safe witnesses. Only completed VFS opens on registered objects, with event-time process facts and a prior matching absence lease, can supply critical canary candidates. Unsupported filesystem paths, fd passing and arbitrary I/O remain explicit limitations.

Independent target snapshot anchors refresh bounded mountinfo absence measurements, including differently named/single-file bind aliases and host procfs exposure. Incarnation, mount namespace and table stability are rechecked. Five-second proof leases are timestamped after the completed measurement, retained in bounded histories, cleared by rotation/deletion/failure and exposed per target in status. Raw paths/payload claims never provide proof. Fanotify has no kernel timestamp here; inotify has no initiating identity. Both remain below automatic-action eligibility. Measured daemon witness threads are suppressed before attribution/delivery; other host access stays explicitly unknown. Incident candidates remain action=log.

Validation passed: go test -p 1 ./..., targeted race tests for canary/kernel/evaluate, go vet ./... and git diff --check. Tests cover traversal/ownership, crash sweep, bind/proc aliases, incarnation mismatch, replacement/rename/deletion/hardlinks/content mutation, real inotify witnessing, rotation/retention/loss, PIDFD matching, batch reply ordering/dequeue expiry/fallback, native completed-open decoding and action-proof timestamp gates. The ELF drift check passes with clang 23.1.3. Corrected the existing native burst replay buffer to match the production ring in sady-97it; default supervisor queues and loss/rate assertions remain intact.

Privileged fanotify denial, supported target mount modes/filesystems and live completed-open attribution remain unverified in this sandbox and are added to low-priority sady-pgiq, including the opt-in SADY_TEST_CANARY=1 smoke test. A strict canary requirement before creation/bind still refuses launch because a target mount-view proof cannot exist yet. Documentation states the sampled-lease, event-time, enforcement and lifecycle limits.
