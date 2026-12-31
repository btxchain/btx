# BTX resource governor

v0.34.20 is the shipped release. `v0.34.19` is the previous shipped release.
BTX uses spare capacity, not user capacity.

Foreground AI, ExactReplay validation, and user-requested model retrieval
always outrank opportunistic mining, seeding, and preservation. Whole-file
retrieve progress counts streamed bytes, so `getmodeljob` does not stay at
0 percent. A restored retrieve job reports `running` once its worker starts.
The whole-file shortcut stays until one piece has arrived.

The governor is a **local policy engine**. It never enters headers, work
validity, fork choice, difficulty, issuance, or transaction validity.
`automatic_spend_atoms` stays 0.

Default mode is `AUTO`. Mining consent is separate: `-automining` only
schedules work after mining is already enabled (`-gen` or first-run mining
checkbox). It does not silently turn a wallet into a miner.

## Components

- `src/node/resource_governor.*` — policy, hysteresis, permits (bitcoin_common)
- `src/rpc/resource_governor.cpp` — RPCs (always compiled)
- `src/pow.cpp` — CandidateMining gated; WinnerReseal not gated
- `VerifyBoundedExactReplay` — Begin/EndValidationWork (validation always wins)
- `btx-modeld` reads `modelnet/governor-permit.json` for upload/preservation.
  A `governor-permit.json` whose `upload_bps` is not an integer is unreadable.
  The host socket is closed.

## Modes

`AUTO` `PERFORMANCE` `BALANCED` `ECO` `MANUAL` `OFF`

## RPC

`getresourcegovernorinfo` `setresourcegovernormode`
`getresourcegovernorpolicy` `setresourcegovernorpolicy` `resetresourcegovernorpolicy`
`pausebackgroundwork` `resumebackgroundwork` `getbackgroundjobs`
`getmininggovernorinfo` `getmodelbandwidthinfo`

## Flags

`-resourcegovernor` `-automining` `-miningmaxintensity`
`-backgroundonbattery` `-backgroundonmetered`
`-governoridleseconds` `-governorcooldownseconds`
`-modeluploadlimit=auto|<size>`

Precedence: CLI > conf > GUI > mode defaults > platform.

A mode set with `setresourcegovernormode` is saved as `resourcegovernor` in
`settings.json` and used after a restart. As every option in that file, it
replaces the value in `btx.conf` (see [btx-conf.md](../btx-conf.md)), and
`-resourcegovernor` on the command line replaces it.

See `policy.md`, `gpu.md`, `network.md`, `power.md`, `platforms.md`,
`reference-audit.md`.
