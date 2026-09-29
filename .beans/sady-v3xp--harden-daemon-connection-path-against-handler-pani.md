---
# sady-v3xp
title: Harden daemon connection path against handler panics
status: completed
type: bug
priority: high
created_at: 2026-09-29T16:00:20Z
updated_at: 2026-09-29T16:06:37Z
parent: sady-hhq1
---

Review of sady-9h43 found no recover() anywhere in the daemon. protocol.Serve goroutines (internal/daemon/protocol/protocol.go:223) run fully client-controlled JSON through spec.ApplyDefaults, Validate, harden.Args and the handler with no panic guard. A single future panic on that path lets any allowed user crash the whole privileged daemon with one malformed request.

## Acceptance
- [x] serveConn (or its goroutine wrapper) recovers panics and returns an internal_error frame instead of crashing the process.
- [x] A test proves a panicking handler yields internal_error and the daemon keeps serving subsequent requests.

## Summary of Changes

Recovered and logged per-request handler panics, returned a fixed internal_error frame, and verified a subsequent request succeeds on the same server. Verified with go test ./..., go vet ./..., and ten race-enabled protocol test runs.
