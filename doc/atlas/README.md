# BTX Atlas

The new standalone application lives in `gui/atlas` in this source tree, on
unpublished branch `release-0.34.19`. v0.34.18 remains the shipped release.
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

Atlas asks the operator to choose a verified, complete local model before a
question is sent to that model. The choice is local. It does not spend, and it
is not remote inference.
