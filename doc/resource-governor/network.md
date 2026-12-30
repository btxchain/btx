# Network policy

v0.34.19 is the shipped release. `v0.34.18` is the previous shipped release.
Spare capacity is not binary idle. A 100 Mbps link using 5 Mbps has spare
capacity. AUTO seeding may use part of it without saturating a consumer
uplink.

Hysteresis (initial defaults):

- outbound util < 25% of ceiling: keep/raise seeding cap
- outbound util > 65% for a few seconds: reduce cap
- RTT > 2× baseline + 20 ms: latency backoff (divide by 4)

User-requested retrieval outranks seeding and preservation. Preservation
yields first. Reciprocal seeding may continue at a reduced ceiling for
control/ACK traffic. Whole-file retrieve progress counts streamed bytes, so
`getmodeljob` does not stay at 0 percent. A restored retrieve job reports
`running` once its worker starts. The whole-file shortcut stays until one
piece has arrived.

Absolute operator `-modeluploadlimit` always wins over AUTO.
`governor-permit.json` `upload_bps` is the helper-facing ceiling.
A `governor-permit.json` whose `upload_bps` is not an integer is unreadable.
The host socket is closed. An integer `upload_bps` still applies.
`btx-modeld` token-buckets piece responses (HTTP 429 when exhausted).

No centralized telemetry. Latency baseline is local peers/gateway only.
