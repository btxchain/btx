# BTX Atlas

The new standalone application lives in `gui/atlas` in this 0.34.20 source tree.
v0.34.20 is the shipped release.
Start with its README, AGENT_HANDOFF, BUILD, FEATURE_PARITY, ARCHITECTURE and
SECURITY_ASSURANCE documents. It is a source candidate and is not a qualified
Qt replacement. Qt retirement depends on full native/functional parity
qualification, not on the existence of a new visual shell. Monetary consensus and
native ModelNet remain unchanged by this additive source overlay.

The Peer network page includes **MatMul synchronization**, derived from existing
`getblockchaininfo` fields. Validation mode, connected/header heights and the
signed frontier are shown separately. Stale-tip and out-of-chain frontier
warnings remain visible even at 100% estimated verification. Remote bans and
replay state are not inferred from these local observations. See
[attestation availability and recovery](../attestation-refusal-recovery.md) for
signer and mirror diagnostics and the #1302 correction. All recovery writes
remain operator-reviewed native operations.

Atlas talks to the local node over JSON-RPC. `btx-cli` and the node JSON-RPC
path can carry a 24 MB `submitblock` request and reply. The node still refuses
a request body above 64 MiB, and it refuses a serialized block above
24,000,000 bytes. Atlas keeps its own request and reply budgets.
Atlas itself does not change consensus. A consensus node with only its own
attestation key can follow a strictly heavier deep fork under
`-deepforkautoresolve`. After connecting a tip, stored HAVE_DATA descendants
are re-offered as block-index candidates. A trusted mirror whose tip already
has quorum stays on that tip when a competing attested branch is off the
signed frontier and has equal or lower work. A set ModelNet or SwapNet allowlist
limits who the local node serves. An empty list stays open. A missing
commercial book refuses ModelNet downloads. A set SwapNet list refuses an
unlisted `swprov` advertisement.

Atlas Models reads native `listmodels` size as `bytes`, format as
`share.format`, and served bytes as `useful_bytes_served`. The journal records
a clean RPC rejection as `REJECTED` and an unknown outcome as `UNKNOWN`. An
interrupted RPC read is retried. Atlas web views ignore a stale wallet,
SwapNet, or network reply after the operator has moved on.

On this 0.34.20 tree, a ModelNet file with a field of the wrong type is kept
at helper start. Restored bounty chain facts reload. Whole-file retrieve
progress counts streamed bytes. A restored retrieve job reports `running`
once its worker starts. `getmodeljob` reports `bytes_committed`. Atlas
Downloads shows native `getmodeltransfers` `percent` from those streamed
bytes. `automatic_spend_atoms` stays `"0"`.

From 0.34.20, `listunspent` shows `spendable: false` for a P2MR coin whose
timelock is not met. `adjust_timelocks` refuses to replace a lock set in the
other unit (block height or time). `removemodel` answers `IO` and keeps the
model bytes while `catalog.json` cannot be read.

Also from 0.34.20, Atlas sends requests of up to 2 MiB, so a payment with many
inputs can be signed. A ninth transaction plan replaces the oldest sent or
never-signed one. Wallet > Coins lists up to 4000 coins. The overview shows
the balance on reused addresses, the history CSV keeps sent amounts numeric,
and Models > Peers lists the node's model peers. Clearing a setting removes it
from `btx.conf`. One malformed SwapNet offer, quote, or swap does not hide
the others.

Atlas asks the operator to choose a verified, complete local model before a
question is sent to that model. The choice is local. It does not spend, and it
is not remote inference.
