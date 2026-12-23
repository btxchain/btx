# Validation and the 0.34.1 handover

Moved from [README.md](../README.md).

## 0.34.1 monetary handover (community forks)

**v0.34.1 is the monetary-consensus handover.** Further monetary-consensus
enhancements are expected to come from **community forks and modifications,
not from a continuing operator release schedule on this line.** That is a
handover, not a roadmap.

The shipped release is **v0.34.18**. This candidate is
**0.34.19** (`CLIENT_VERSION_IS_RELEASE=true`, `CLIENT_VERSION_RC=0`, `CLIENT_VERSION_BUILD=19`). `btxd -version` prints `v0.34.19`.
The Native Model Network is an **isolated in-tree plane** on the 0.34.6
monetary baseline: it does not change ExactReplay, issuance, or fork choice,
and it does not revoke this handover. See
[Native Model Network (0.34.7)](btx-model-network.md#native-model-network-0347) and
[Historical shipping baseline — v0.34.9](release-history.md#historical-shipping-baseline--0349).

The two documents that make the handover real, rather than a slogan:

- [doc/btx-fork-golden-self-sufficiency.md](btx-fork-golden-self-sufficiency.md)
  — how a fork adds its own ExactReplay golden, reseals against its own freeze,
  and mines without asking this line to bless a device.
- [doc/release-process.md](release-process.md) — how a third party cuts
  the next seal, corpus, and tarballs from this code without the original
  machines or keys.

### What makes that claim verifiable

1. **A consensus node validates independently.** With no pin, no signers, and
   no threshold configured, it accepts a block because **this node
   ExactReplay'd it**, never because a key signed it.
2. **Archives are ADDR-only pointers.** They run `-matmulvalidation=relay`,
   report `chain_oracle=false`, and refuse to start if handed a pin, a key, a
   serve flag, a blocklist, or open attestors.
3. **Mining admission is a byte-exact TensorOps self-test**, not a
   device-name string. Any hardware that proves byte-exact INT8→INT32 GEMM
   qualifies, regardless of vendor.
4. **The golden manifest is a local mining-admission belt, not a network
   blessing.** A fork adds its own row, rebuilds, reseals against **its**
   freeze, and other nodes ExactReplay the resulting blocks regardless of
   whose manifest produced them. Do not ask this repository to bless a
   golden.
5. **`-miningpeermesh`** means the mining peer set is no longer hardcoded to
   operator domains. When set, it replaces the compiled list entirely.
6. **Observed in production:** the network produced and accepted blocks up to
   **199328** while both operator nodes sat at **199300**. Consensus formed
   without us.

### What is still ours (say this plainly)

A handover document that hides remaining dependencies is not a handover.

- **Bootstrap still depends on operator-run hosts.** The three DNS seeds
  (`node.btx.dev`, `node.btxchain.org`, `node.btx.tools`) and **both** compiled
  fixed seeds in `src/chainparamsseeds.h` resolve to operator-run machines.
  New-node introduction currently goes through us. The fix is community-run
  seeds across distinct ASNs, regenerated into `chainparamsseeds.h`. That is
  an invitation, not a future operator deliverable from this repo.
- **Trusted-mode nodes follow a pin they configured, not a compiled-in key.**
  That mode is opt-in and only for CPU-only machines that cannot ExactReplay.
  After v0.34.1 the original operator does not commit to running signers; see
  [Notice to trusted-mirror operators](#notice-to-trusted-mirror-operators-repoint-or-move-to-consensus).
  Consensus miners and GPU full nodes do not use it.

### Notice to trusted-mirror operators: repoint or move to consensus

If you run `-matmulvalidation=trusted`, read this before upgrading.

**The pin is your choice, not ours.** There is no compiled-in signer key
anywhere in this tree — `grep` `chainparams.cpp` and you will not find one.
Your `-matmultrustedpubkey` entries and your `-matmultrustedthreshold` are
config lines you own. They point at whichever GPU nodes *you* decided to
trust. If that is currently the original operator's keys, it is because those
were the keys that existed, not because the software prefers them.

**We are stepping back.** After v0.34.1 the original operator no longer
commits to running attestation signers. Nodes in `trusted` mode follow a pin;
if the keys you have listed stop signing, your node stops advancing. That is
not a defect, it is what delegated validation means.

**Your options, in order of preference:**

1. **Move to `-matmulvalidation=consensus`.** This is the real fix. A consensus
   node needs no pin, no signers, and no threshold — it accepts a block because
   *this node* ExactReplay'd it. It requires a GPU that passes the byte-exact
   TensorOps self-test. No permission from anyone is involved.
2. **Repoint the pin at signers you actually trust.** Any GPU node running a
   local signing key can attest. Configure two independent ones and keep
   `-matmultrustedthreshold=2`. Mainnet refuses a 1-of-1 quorum for good
   reason: a single stolen key would be sole proof-of-work authority for your
   node.
3. **Revoke specific keys without changing your pin** using
   `-matmulattestationblocklist=<hex>`. Attestations from a blocked key are
   never counted, even if the key is still listed. It is fail-closed: a block
   that would leave you below your own threshold is refused.

**What a trusted mirror is not.** The startup banner says it plainly — a
trusted mirror performs ordinary block, body, and script validation but
delegates the Profile-1 ExactReplay verdict to a configured quorum. It is not
an independently validating full node. That is a reasonable trade for a
CPU-only machine. It should be a deliberate choice, not an inherited default.

Consensus miners and GPU full nodes are unaffected by any of this. They never
consult a pin.

## Automatic convergence (0.34.5)

A node that has fallen behind the majority — inherited datadir, frozen
tip, or a parked deep fork — recovers on binary upgrade with no operator
action, no `invalidateblock`, and no snapshot surgery. Header sync walks
forward from the batch terminal. GPU ExactReplay budget is spent on the
lowest unverified body whose parent is connectable. A stale node
(default 600s) may acquire at most two strictly-heavier competing towers
out to tip+2048.

Switching onto an acquired deep fork stays gated. A parked deep majority
fork is un-parked only once its entire suffix is locally
ExactReplay-verified (`BLOCK_HAVE_DATA` + `BLOCK_EXACT_REPLAY_VERIFIED`,
a bit set only by a local byte-exact re-execution of the block's MatMul
PoW). A forged or header-only tower fails that re-execution and stays
parked. The depth-6 dump-and-run park is intact.

Recovery is permissionless: the node re-derives majority truth by
re-running the GPU-native proof of work, not by trusting a peer, a
signed checkpoint, a quorum shortcut, or a CPU oracle. Details:
[0.34.5 release notes](release-notes/release-notes-0.34.5.md).

## MatMul v4.7 transition

Mainnet Epoch A uses one atomic `nMatMulV4Height = nMatMulBMX4CHeight =
nMatMulRCHeight = 185000` tuple. Testnet and signet heights remain disabled, as
do Epochs B–D, DRLT, and coupled RC. EncDr ExactReplay digest is unchanged
(`b4777985…`).

The transition deliberately separates verification authority from workload
size:

1. **Epoch A:** Profile 1 mining with epsilon-zero ExactReplay required for
   every claimed block; succinct proofs may run only as optional shadow data.
2. **Epoch B:** Profile 1 with both a mandatory durable proof and ExactReplay.
3. **Epoch C:** Profile 1 with the succinct proof as consensus authority;
   ExactReplay becomes an optional audit.
4. **Epoch D:** Profile 2 with succinct-proof authority, activated at a
   separate height with its own workload/difficulty calibration.

Profile 1 is the live ExactReplay epoch. Profile 2 is retained
for the later proof-authoritative workload; it is not a routine-replay
requirement for Epoch A. The 182-byte digest-only header and header-derived
work statement are preserved across the transition. See the
[canonical transition roadmap](btx-matmul-v4.7-transition-roadmap.md)
and [ExactReplay launch-candidate gates](matmul-v4-exact-replay-launch-candidate.md).

While Epoch A still uses ExactReplay as consensus authority, a validating
node runs `-matmulvalidation=consensus` and needs no pin. CPU archives that
cannot ExactReplay may opt into trusted-mirror with attestors they choose;
that is community-fork topology, not a shipped signer set. The 0.34.1
monetary handover still applies. This tree is **0.34.19**. The shipped release is **v0.34.18**. Historical
notes live in
[doc/btx-gpu-verified-network-transition.md](btx-gpu-verified-network-transition.md).

**Shielded pool (closed).** The pool operated from genesis. At height
**199300** it is closed in both directions: no new shielded credits, no
shielded spends, remaining balance treated as burned. Nodes past that height
do not maintain shielded state. Pre-close history (125000/128000 sunset rules,
Smile v2 launch figures, ring-size notes) is documentation of a finished
feature, not a live surface. See [Shielded Pool](btx-protocol.md#shielded-pool).

---

## GPU-verified network (three-phase)

That three-phase topology is **community-fork work**. The 0.34.1 monetary
handover still applies. This tree is **0.34.19**. The shipped release is **v0.34.18**.

Profile 1 ExactReplay is the Epoch-A consensus check. It needs a qualified
GPU. The recommended mode is `-matmulvalidation=consensus`: **this node**
ExactReplays and needs no attestor pin. The network designates no canonical
ExactReplay attestors.

CPU-only machines that cannot ExactReplay may **opt in** to
`-matmulvalidation=trusted` and pin attestors they independently trust and
can reach. Public IBD/RPC seeds can stay on ordinary VPS hardware only
under that operator-trust topology, not as independent validation.
Discover reachable attestors/archives via the
`MATMUL_ATTESTATION_ARCHIVE` / `MATMUL_TRUSTED_MIRROR` service flags.
Prefer M≥2 independent signers. There is no shipped default pin; following
a stale unpublished set rejects real attestations as `untrusted-signer`.

The project is moving the public introduction layer off MatMul authority
in three releases so the public network does not take on unsustainable GPU
infra before difficulty, peering, and attestor diversity can carry it:

1. **Consensus dump floor + CPU archives as light clients of a local pin.**
   Mainnet `nBits` cannot go easier than compact `0x1f0a3d70` from height
   **191714** (ASERT half-life 14400 at 191715). P2P catch-up is fixed so
   CPU archives can pull headers and attestations from GPU peers they
   chose to follow. Still an operator-trust topology, not independent
   validation. Still 1-of-1 if the operator pins a single key.
2. **Add GPU attestors you trust (M-of-N).** Repeat `-matmultrustedpubkey`,
   raise `-matmultrustedthreshold`. Archives that remain CPU stay on
   `trusted` with **your** keys. Independent miners keep talking to seeds.
   Adding `N` with `M=1` is only availability; `M≥2` is what removes a
   single key as PoW authority for that archive.

```ini
# Default validating node: ExactReplay, no pin.
matmulvalidation=consensus
# Opt-in trusted-mirror (CPU-only). Supply YOUR keys — none ship:
# matmulvalidation=trusted
# matmultrustedpubkey=<compressed secp256k1 of an attestor you trust>
# matmultrustedpubkey=<second independent attestor>
# matmultrustedthreshold=2
```

```bash
btx-cli getmatmultrustedstatus
# consensus default: configured=false (no pin). That is expected.
# trusted opt-in: configured=true and trusted_signer_pubkeys = the keys
# you listed, not a repository-published set.
```

A miner that omits a pin still ExactReplays. `getmatmulattestedtip` is
empty until you pin attestors you can reach; that is telemetry, not
consensus. Do not load `-matmulattestationsignerkeyfile` on a miner.
3. **Convert public seeds to discovery relays.** Each public DNS/`addnode`
   host runs `-matmulvalidation=relay`: ADDR only, no pin, no GETMMATTEST,
   no `NODE_NETWORK`. Archives that opt into trusted-mirror follow GPU
   attestors they pin locally; GPU attestors stay off DNS (`-discover=0`).
   See
   [doc/design/0.34-discovery-relay.md](design/0.34-discovery-relay.md).

Full contract, roll order, and what is *not* dropped (Epochs B–D, light
clients, `nBits` as difficulty):
[doc/btx-gpu-verified-network-transition.md](btx-gpu-verified-network-transition.md).
Trusted-mirror mechanics:
[doc/btx-matmul-trusted-rpc-mirrors.md](btx-matmul-trusted-rpc-mirrors.md).
