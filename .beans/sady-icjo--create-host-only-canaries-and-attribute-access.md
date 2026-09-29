---
# sady-icjo
title: Create host-only canaries and attribute access
status: todo
type: task
priority: normal
created_at: 2026-09-29T14:53:51Z
updated_at: 2026-09-29T14:53:51Z
parent: sady-hhq1
blocked_by:
    - sady-zdt1
    - sady-tm2t
    - sady-1l6e
---

Create harmless root-owned canaries outside target mount views, watch their object identities, rotate with bounded old-canary retention, and emit attributable access findings. Support tested fanotify permission handling and audit/eBPF fallback.

## Acceptance
- [ ] Reject symlink traversal and prove canary absence from each target mount view.
- [ ] Permission listener responds within deadline under configured failure policy.
- [ ] Inotify-only access remains unattributed and never auto-freezes a target.
- [ ] Cover rename, deletion, rotation, host admin access and watcher loss.
