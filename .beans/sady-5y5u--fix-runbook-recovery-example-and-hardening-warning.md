---
# sady-5y5u
title: Fix runbook recovery example and hardening warning
status: completed
type: task
priority: low
created_at: 2026-10-15T07:54:21Z
updated_at: 2026-10-15T07:55:32Z
parent: sady-hhq1
---

Review of sady-4zg8: docs/operations.md's out-of-band frozen-target recovery block is commented for both rootful and rootless stores but every example command shows the rootless socket URL; an operator on a rootful store following it under incident pressure gets a connection error instead of recovery steps. Also, the unit deliberately avoids namespace sandboxing and the docs warn generally, but the Falco witness has a hard /tmp prefix requirement, so an explicit line stating that PrivateTmp (or any private tmpfs) breaks the Falco attachment witness would prevent the most tempting mis-hardening.

## Acceptance
- [x] The recovery examples show both the rootful (/run/podman/podman.sock as root) and rootless endpoint URLs.
- [x] The unit-hardening warning names PrivateTmp's interaction with the Falco witness prefix explicitly.

## Summary of Changes
- Split out-of-band recovery into explicit rootful commands using sudo and /run/podman/podman.sock, and rootless commands run by the configured owner using /run/user/<UID>/podman/podman.sock. Both show inspect/unpause/readback with the full immutable ID.
- Documented that PrivateTmp or a private tmpfs over /tmp breaks the packaged Falco witness's host-visible /tmp/sady-falco-witness- prefix, with TMPDIR and shared host /tmp requirements.
- Checked the wording against the adapter's os.CreateTemp call and examples/falco-witness.yaml; reviewed command endpoints and whitespace. Documentation-only change; no runtime tests needed.
