# BTX Atlas — native replacement application source candidate

A new standalone BTX desktop application, not a Qt WebView page. The interface is
framework-free ES modules, semantic DOM and a custom WebGL2/Canvas renderer. A
Rust/Tauri host owns node authentication, exact financial operations, native
confirmation, file access and the bounded local-model session. `btxd` remains the
monetary, ModelNet and swarm authority.

Atlas in this source tree is the 0.34.20 source.
v0.34.20 is the shipped release. The node refuses a serialized block
above 24,000,000 bytes. Atlas talks to that node. Atlas itself does not
change consensus. A consensus node with only its own attestation key can
follow a strictly heavier deep fork under `-deepforkautoresolve`. After
connecting a tip, stored HAVE_DATA descendants are re-offered as block-index
candidates. A trusted mirror whose tip already has quorum stays on that tip
when a competing attested branch is off the signed frontier and has equal or
lower work. A missing
commercial book refuses ModelNet downloads.
A set SwapNet list refuses an unlisted `swprov` advertisement. Atlas Models
reads native `listmodels` size as `bytes`, format as `share.format`, and
served bytes as `useful_bytes_served`. The journal records a clean RPC
rejection as `REJECTED` and an unknown outcome as `UNKNOWN`. An interrupted
RPC read is retried. Atlas web views ignore a stale wallet, SwapNet, or
network reply after the operator has moved on. On this 0.34.20 tree, a
ModelNet file with a field of the wrong type is kept at helper start.
Restored bounty chain facts reload. Whole-file retrieve progress counts
streamed bytes. A restored retrieve job reports `running` once its worker
starts. `getmodeljob` reports `bytes_committed`. Atlas Downloads shows
native `getmodeltransfers` `percent` from those streamed bytes.
`automatic_spend_atoms` stays `"0"`. The original
overlay was based on PR #245 / `btx-035/swarm`, commit
`18ea826ee3d82edf65a274c00316bd118ed731d2`; that is historical provenance,
not the current integration target. Build and qualify the exact branch commit
being reviewed.

## Read the qualification boundary first

This remains a **source candidate**, not a verified complete Qt replacement.
`Cargo.lock` is checked in. `VALIDATION.md` records the original authoring limits
and later native compile/test observations; none substitutes for qualification
of the current integration commit. Use the locked dependency closure in
`BUILD.md`, run the native/platform and parity gates, and preserve failures and
NOT_RUN results. Missing desktop/localization/recovery details are recorded in
`FEATURE_PARITY.md`. Qt remains available while those gates are unresolved.

The package does not claim end-to-end formal security, worst-case performance,
full accessibility conformance, native sandbox qualification or independently
verified distributed model execution. A small finite abstract approval model
was checked; that is not proof that the implementation refines that model.

## Implemented source

* Twelve workspaces: Atlas, Models, Swarms, Work, Research, Economy, Compute,
  Mining, Wallet, Activity, Tools and Settings. Contextual inspector, searchable
  lists, command palette, responsive layout, accessible table counterparts and
  a local-assistant drawer.
* Deterministic perspective/flat graph renderer, local layout worker, bounded
  typed arrays, generation checks, event-driven drawing and explicit disposal.
  GPU-visible data is bounded; larger source graphs are explicitly sampled.
* An exact money library in Rust and JavaScript; native transaction preparation,
  recipient/change/fee/input verification, unchanged-transaction checks after
  signing, separate sign/broadcast reviews and no automatic unknown-outcome retry.
* Wallet selection, balances, transaction pages, receive QR, coin selection and
  locking, address labels, PSBT import/inspection/sign/finalize workflows and
  administration templates. Templates are checked against the node's `help`;
  an unavailable method remains unavailable rather than simulated.
* **260 operation templates** and **59 node-configuration keys** in the current
  checked-in catalogues. The 26 Qt
  model RPCs that had no template now have one, plus dedicated model panels.
  A template is not evidence of a tested replacement for every Qt interaction.
* Native-only loopback RPC authentication, strict bounded JSON, separate read
  allowlist, native immutable approvals, a durable redacted journal that records
  `REJECTED` versus `UNKNOWN`, EINTR retry of an interrupted RPC read, selected-file
  configuration editing with conflict detection and explicit login-start control.
  Web views drop a stale reply after the operator has moved on.
* A local-model bridge using the real `generatemodel` contract, limited sessions,
  bounded redacted observations, no wallet/shell/write tools, and no cloud fallback.
  The next question is sent only when the picker matches the authorized local
  session, and the reply shows the generating model name.
* Read-only validated generated surface documents, local revision history,
  workflow draft DAGs, evidence comparison and model-activation capture inspection.
  The optional manual SafeTensors capture script records real local Linear outputs;
  it is not bundled inference, a scientific qualification or a native data grant.
* Additive integration tool, CMake entry, CI definitions, native test sources,
  a disposable-regtest harness, Qt source scanner and a fail-closed release gate.
* Peer-network MatMul diagnostics from existing `getblockchaininfo`: validation
  tier, connected/header heights and returned signed-frontier observations.
  Stale-tip and out-of-chain frontier warnings remain visible at 100% estimated
  verification. Missing observations stay unavailable. Atlas does not infer a
  remote signer's ban list or replay completion from these fields.

## First use

Work from the integrated repository checkout. Follow `BUILD.md` for a locked
native build, then connect to the operator's local node using its cookie and
actual RPC endpoint. Historical overlay installation instructions in
`AGENT_HANDOFF.md` describe the initial import; do not reapply that old overlay
over the integrated source.

A browser preview is available without Rust, from `gui/atlas`:

```sh
python3 ../../contrib/atlas/preview.py
```

Then open the printed loopback URL and choose the explicitly labelled demo.
Browser mode has **no RPC transport**, wallet writes or model execution. It is
not a browser-accessible financial gateway. Actual native mode requires a running
local BTX node, its RPC port and a cookie chosen in an OS dialog.

## Tests and reports

See `VALIDATION.md`, `BUILD.md` and the validation records supplied with the
integration package. Run `node --test tests/*.test.mjs` from this directory for
the complete frontend suite, including `attestation-status.test.mjs`; run
`node tests/static-audit.mjs` for source-structure checks. Reports distinguish
executed tests from supplied-but-unrun tests. Benchmarks are synthetic CPU
microbenchmarks on the recorded host, not GPU frame-rate or whole-app RSS claims.

For #1302, signer-first rollout, targeted ban recovery and interpretation of the
GUI's local observations, read
[attestation availability and recovery](../../doc/attestation-refusal-recovery.md).
Neither the diagnostic panel nor the GUI clears a ban automatically.

## Non-goals of this change

No consensus rewrite, new swarm daemon, new model-admission bypass, forced
checkpoint replacement, new automatic-spending permission, cloud model service,
remote RPC dashboard, JavaScript evaluation of model output or key custody.
Qt is retained as a rollback path until the new app is qualified. It is not used
as a runtime dependency by this new application.
