---
# sady-mdlg
title: Replace string-matched identity error with a sentinel
status: completed
type: task
priority: low
created_at: 2026-09-30T05:17:23Z
updated_at: 2026-09-30T05:43:22Z
parent: sady-hhq1
---

Review of sady-tm2t: tracker.go marks a node reused when strings.Contains(readErr.Error(), "PID/start-time changed"). It is a redundant defense layer (census retirement and the resolve-time pidNodes check are independent), but it rots silently if the message wording changes. Return an errors.Is-able sentinel from the read path and match on it. While touching the file, the alert ring scans (recordLocked per-observation scan, Alerts() copy) can ride along with any throughput work under sady burst handling.

## Acceptance
- [x] The read path exposes a sentinel error; the reuse marking checks errors.Is.
- [x] A test pins the reuse marking independently of message wording.


## Summary of Changes

Added ErrPIDReused and wrapped it for initial, during-read and cached identity mismatches. Node reuse marking uses errors.Is rather than error text. The regression checks both the actual read path and a wrapped sentinel with unrelated wording, independently of census/PID-index defenses. Alert ring work is included in sady-rsy3. Full tests, vet and race checks passed.
