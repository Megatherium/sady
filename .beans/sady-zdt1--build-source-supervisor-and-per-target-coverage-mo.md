---
# sady-zdt1
title: Build source supervisor and per-target coverage model
status: completed
type: task
priority: high
created_at: 2026-09-29T14:53:11Z
updated_at: 2026-09-29T20:52:39Z
parent: sady-hhq1
blocked_by:
    - sady-9h43
---

Implement source Probe/Start/Health/Stop contracts, normalized observations, bounded event ingress and per-objective coverage. Activate only after a real attach or safe test event; account for queue and sensor losses.

## Acceptance
- [x] Failed attach, source exit, stale health and dropped events change coverage immediately.
- [x] A source cannot assert target identity without attribution.
- [x] Poll and event coverage are recorded separately and strict requirements can refuse launch.
- [x] Use fake sources to verify overflow, recovery and source disagreement behavior.


## Summary of Changes

- Added source Probe/Start/Health/Stop contracts, one lifecycle worker per mechanism, verified attach evidence, immediate exit monitoring, bounded adapter contexts, stale-health expiry, explicit operator reprobe, and stop-before-reattach protection.
- Added normalized observations with source/run/session/sequence provenance, copied bounded payloads, raw process/object evidence, and no source-supplied target/confidence fields. Independent identity attribution remains the separate sady-tm2t task.
- Added bounded per-source ingress and shared downstream queues. Overflow, malformed observations, and sensor loss notifications immediately degrade coverage. Health counters are a backstop; recovery requires resynchronization or a fresh attachment and retains cumulative loss history. Stale health replies cannot roll counters back, and counters saturate rather than wrap.
- Added per-target objective coverage that retains poll/event/delivery mechanisms, measured store scope, health, losses, and attribution gaps. Healthy polling cannot satisfy event coverage or mask source disagreement.
- Integrated source lifecycle into daemon Run, exposed source and per-target coverage in status from one source snapshot, and made prepare and strict bind evaluate live coverage. Reprobe performs actual lifecycle refresh and reports failure explicitly.
- Built-in host mechanisms remain explicitly unavailable until their adapter tasks land; configuration and Podman binding do not invent source coverage or host process attribution. Continuous pre-execution coverage remains refused.
- Tests cover probe/attach failure, exit during slow health calls, stale health, overflow, resynchronization, sensor loss, old samples and old callbacks, scope, attribution, disagreement, failed stop, normalization, strict prepare/bind, and operator reprobe.
- Passed go test ./..., go vet ./..., daemon race tests, and a compiled CLI smoke against rootless Podman confirming explicit absent-source status and strict event-time refusal before launch.
