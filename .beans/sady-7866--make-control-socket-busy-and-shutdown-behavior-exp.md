---
# sady-7866
title: Make control socket busy and shutdown behavior explicit
status: completed
type: task
priority: normal
created_at: 2026-09-29T16:00:31Z
updated_at: 2026-09-29T16:06:37Z
parent: sady-hhq1
---

Review of sady-9h43 found protocol rough edges that are cheap to fix and expensive to debug later.

- protocol.Serve closes connections silently when the 64-slot semaphore is full (protocol.go:225); clients see an unexplained EOF. Return a server_busy error frame instead.
- protocol.Call sets a fixed 5s deadline and ignores the caller context for I/O (protocol.go:262); a caller passing a shorter context still blocks up to 5s. Derive the deadline from the context.
- Graceful shutdown abandons in-flight requests instead of draining the semaphore.
- Pre-auth failure frames (credentials_unavailable, invalid_frame) echo raw err.Error() to unauthenticated peers; return fixed messages and keep details in daemon logs.

## Acceptance
- [x] Overload and shutdown paths return explicit error frames; no silent EOFs.
- [x] Client deadline honors the caller context.
- [x] Tests cover the busy path and the shortened-context client.

## Summary of Changes

Added server_busy and server_shutting_down responses, drained active workers during shutdown, replaced pre-authorization error details with fixed messages, and made client I/O honor caller deadlines and cancellation. Added busy, drain, shutdown and short-context tests. Verified with go test ./..., go vet ./..., and ten race-enabled protocol test runs.
