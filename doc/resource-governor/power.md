# Power, thermal, battery

v0.34.20 is the shipped release. `v0.34.19` is the previous shipped release.

Thermal states: UNKNOWN, NORMAL, WARM, HOT, CRITICAL.

- NORMAL: opportunistic work
- WARM: mining intensity capped at 50%
- HOT: pause mining; reduce preservation
- CRITICAL: stop optional background jobs

Desktop/server on AC: normal AUTO.

Laptop on battery: background mining off (`-backgroundonbattery=0`). On Linux
the adapter and the battery are found by their `type` in
`/sys/class/power_supply`, whatever the firmware calls them.
Preservation strongly reduced. User-requested downloads still allowed.

Metered networks: `-backgroundonmetered=0` pauses preservation and
strongly reduces seeding.

PERFORMANCE/MANUAL: server operators may run continuously without
desktop-idle heuristics.
