# BTX protocol

Moved from [README.md](../README.md).

## Chain Parameters

| Parameter | Value |
|---|---|
| **PoW Algorithm** | MatMul PoW (matrix multiplication over F_{2^31 - 1}) |
| **Block Time** | 90 s target spacing from genesis |
| **Block Limits** | 24 MB serialized, 24 MWU weight, 480k sigops cost |
| **Max Supply** | 21 000 000 BTX |
| **Initial Block Reward** | 20 BTX |
| **Halving Interval** | 525 000 blocks |
| **Difficulty Adjustment** | ASERT (aserti3-2d), per-block, active from block 0 |
| **Address Format** | Bech32m witness v2 P2MR: `btx1z...` (HRP `btx`) |
| **Shielded Address Format** | `btxs1...` (Bech32m shielded) |
| **Mainnet P2P Port** | 19335 |
| **Mainnet RPC Port** | 19334 |
| **Consensus Outputs** | P2MR-only witness v2 `OP_2 <32>` + `OP_RETURN` (mainnet/testnet/testnet4) |
| **Consensus Features** | Reduced-data limits from genesis (BIP 110-style) |
| **PQ Signatures** | ML-DSA-44 (primary) + SLH-DSA-SHAKE-128s (backup) via witness v2 P2MR |
| **Shielded Pool** | Lattice-based confidential transactions, active from genesis; new shielded credits disabled at block 125000 |
| **Default Shielded Ring Size** | 8 |
| **Supported Shielded Ring Sizes** | 8..32 on the current wire / consensus surface |
| **Dandelion++ Relay** | Stem-then-fluff privacy relay, activates at block 250 000 |

### Block Reward Schedule

| Block Range | Reward |
|---|---|
| 0 -- 524 999 | 20 BTX |
| 525 000 -- 1 049 999 | 10 BTX |
| 1 050 000 -- 1 574 999 | 5 BTX |
| 1 575 000 -- 2 099 999 | 2.5 BTX |
| ... | halves every 525 000 blocks until 0 |

---

## MatMul Proof of Work

MatMul PoW is an AI-infrastructure-friendly proof of work based on the paper
*"Proofs of Useful Work from Arbitrary Matrix Multiplication"*
(Komargodski, Schen, Weinstein —
[arXiv:2504.09971](https://arxiv.org/abs/2504.09971), April 2025).

Instead of brute-force hashing, miners perform matrix multiplications over a
Mersenne prime field (q = 2^31 - 1). The core work unit — large dense matrix
multiplication — is the same operation that dominates GPU workloads for
training and **local** inference. That is why a BTX node already has
compute. The 0.34.7 Native Model Network then **delivers models and
optional payment** to that node. BTX does not sell remote inference and
does not expose an inference endpoint.

> **MatMul v4.7 Resident Curriculum — Epoch A is live at height 185000.**
> The implementation preserves the 182-byte digest-only header and a
> header-derived work statement, but divides the consensus change into four
> separately activated epochs:
>
> - **A:** Profile 1 with epsilon-zero ExactReplay authority and optional
>   shadow proofs.
> - **B:** Profile 1 with a mandatory durable proof **and** ExactReplay.
> - **C:** Profile 1 with the succinct proof as authority; ExactReplay becomes
>   optional audit policy.
> - **D:** Profile 2 with proof authority and an atomic workload/difficulty
>   recalibration.
>
> Profile 1 is four sequential rounds, 16 FFN layers, `b_seq=16,384`, and
> `T_leaf=1,024`. Profile 2 is approximately 16 times heavier and is not a
> routine validator requirement at launch. Sampled/Freivalds carriers and
> unfinished GKR/FRI machinery are never allowed to silently become
> authority. Mainnet schedules Epoch A at the release-selected atomic `H_A`
> (v4 = BMX4C = RC, with a final-binary RC ASERT rescale);
> testnet and signet heights remain disabled, and Epochs B–D require
> separate future activation heights. See the
> [canonical roadmap](btx-matmul-v4.7-transition-roadmap.md) and
> [Epoch-A launch gates](matmul-v4-exact-replay-launch-candidate.md).

### MatMul v4.7 — Profile 1 ExactReplay build and measurement

The Epoch-A consensus oracle is full Profile 1 ExactReplay. Accelerated
implementations must be byte-identical to the portable reference. In
production `strict-device` mode, a device mismatch is a local accelerator
failure: the block remains retryable and the announcing peer is neither
punished nor given a cached invalid verdict. It does NOT quarantine the
provider -- a sole device disagreement cannot take a healthy provider out of
service (`IsUnconfirmedMismatch`); only an `ExecutionFailure` is quarantinable
(`IsQuarantinableExecutionFailure`, src/matmul/matmul_v4_rc_gkr.cpp). The
portable oracle is available only through the explicit pre-activation
`auto-fallback` or offline `cpu-diagnostic` policies; it is not an automatic
inline production retry.

**Build with full acceleration.** The portable CPU path remains the
deterministic oracle, not the Epoch-A performance baseline:

```bash
# CUDA (e.g. sm_120 / Blackwell-class; see src/CMakeLists.txt for native MXFP4 recipes)
cmake -B build -DBTX_ENABLE_CUDA_EXPERIMENTAL=ON -DBTX_CUDA_ARCHITECTURES=120
# AMD ROCm/HIP and Apple Metal are selected the same way via their backend TUs.
cmake --build build -j
```

**Select the mining backend** (auto-detects the best admissible device by
default; override per run):

```bash
BTX_MATMUL_V4_BACKEND=auto   # developer convenience; may resolve to CPU
BTX_MATMUL_V4_BACKEND=cuda   # request a specific backend
BTX_MATMUL_V4_BACKEND=cpu    # force the portable scalar path
```

Production qualification must additionally require the requested backend and
fail on any fallback; selecting a backend name without checking device
coverage telemetry is not certification.

**Benchmark Profile 1 end to end:**

```bash
cmake --build build --target matmul-v4-rc-harness
BTX_MATMUL_V4_BACKEND=metal \
  build/bin/matmul-v4-rc-harness \
  --base-production --episodes 100 --backend metal \
  --source-revision "$(git rev-parse --short=12 HEAD)" \
  --out profile1-metal-loaded-100.json
```

Use the strict CUDA equivalent on NVIDIA. Activation review requires at least
100 continuous dimension-bound samples, frozen cross-machine digest parity,
and actual-consensus back-to-back/reorg scenarios—not a toy run, sampled
carrier timing, or a Profile 2 replay.

### Currently active pre-v4.7 algorithm

### How It Works

1. **Seed derivation**: Two deterministic seeds (`seed_a`, `seed_b`) are derived
   from the previous block hash and current height. Miners cannot choose
   favorable matrices.

2. **Matrix generation**: Seeds expand into two n x n matrices (A, B) over F_q.

3. **Noise injection**: A low-rank noise perturbation (rank r) is generated from
   the block header and nonce, producing A' = A + E and B' = B + F. This
   prevents precomputation.

4. **Matrix multiplication**: The miner computes C' = A' x B' — a standard
   dense matrix product.

5. **Transcript hashing**: The result is canonicalized into block-sized chunks,
   compressed with a deterministic vector, and hashed with SHA-256.

6. **Difficulty check**: If the transcript hash meets the target, the block is
   valid.

### Two-Phase Validation

- **Phase 1** (O(1)): Checks header fields, dimension bounds, seed validity,
  and that the digest meets the target. Every node runs this on every block.
- **Phase 2** (O(n^3)): Reconstructs matrices, performs the full multiplication,
  and verifies the transcript hash. Rate-limited to 8 verifications per peer
  per minute. Only applied to recent blocks (last 1000 on mainnet).

From block `61000`, mainnet validation switches to the
product-committed digest path for MatMul proof-of-work hardening. The
historical bootstrap/ASERT/pre-hash mainnet schedule remains frozen at
`50000`; only the newer post-launch hardening activations live at `61000`.
The current source of truth for that transition and its regression coverage is
[doc/btx-matmul-product-digest-mining-fix-2026-04-03.md](btx-matmul-product-digest-mining-fix-2026-04-03.md).

### Parameters by Network

| Parameter | Mainnet | Testnet | Regtest |
|---|---|---|---|
| Matrix dimension (n) | 512 | 256 | 64 |
| Transcript block size (b) | 16 | 8 | 8 |
| Noise rank (r) | 8 | 4 | 4 |
| Pre-hash epsilon bits | 10 (18 from block 50 000) | 10 | 10 |
| Validation window | 1000 | 500 | 10 |
| Phase 2 ban threshold | 3 | unlimited | unlimited |

### Block Header

The BTX block header extends Bitcoin's 80-byte header:

```
nVersion        (4 bytes)      Block version
hashPrevBlock   (32 bytes)     Previous block hash
hashMerkleRoot  (32 bytes)     Transaction merkle root
nTime           (4 bytes)      Block timestamp
nBits           (4 bytes)      Difficulty target (compact)
nNonce64        (8 bytes)      64-bit mining nonce
matmul_digest   (32 bytes)     SHA-256 of MatMul transcript
matmul_dim      (2 bytes)      Matrix dimension used
seed_a          (32 bytes)     Deterministic seed for matrix A
seed_b          (32 bytes)     Deterministic seed for matrix B
```

Total serialized header: ~182 bytes.

For the full MatMul PoW specification, see
[doc/btx-matmul-pow-spec.md](btx-matmul-pow-spec.md).

---

## Post-Quantum Cryptography

BTX implements **NIST-standardized post-quantum digital signatures** through a
new output type called **P2MR** (Pay-to-Merkle-Root), activated as **witness
version 2**.

### Algorithms

| Algorithm | Role | Pubkey | Signature | Type |
|---|---|---|---|---|
| **ML-DSA-44** (Dilithium) | Primary | 1312 bytes | 2420 bytes | Lattice-based |
| **SLH-DSA-SHAKE-128s** (SPHINCS+) | Backup | 32 bytes | 7856 bytes | Hash-based |

BTX keeps ML-DSA-44 as the active primary algorithm today. Falcon-512 is not
enabled yet, but this branch reserves P2MR soft-fork slots for a future Falcon
activation path once implementations, audits, and operational tooling are
mature enough to ship safely.

### P2MR Design

P2MR uses a **hybrid two-leaf Merkle tree**:

- **Primary leaf**: `<1312-byte-pubkey> OP_CHECKSIG_MLDSA` — lattice-based
  ML-DSA-44 signature for everyday transactions.
- **Backup leaf**: `<32-byte-pubkey> OP_CHECKSIG_SLHDSA` — stateless
  hash-based SLH-DSA signature for key-compromise recovery.

The witness program is a 32-byte Merkle root: `OP_2 <merkle-root>`. Addresses
use Bech32m encoding with witness version 2, giving the prefix `btx1z...`.

### Script Opcodes

| Opcode | Function |
|---|---|
| `OP_CHECKSIG_MLDSA` | Verify ML-DSA-44 signature against P2MR sighash |
| `OP_CHECKSIG_SLHDSA` | Verify SLH-DSA-SHAKE-128s signature against P2MR sighash |
| `OP_CHECKSIGADD_MLDSA` | Accumulate ML-DSA signature result for threshold multisig |
| `OP_CHECKSIGADD_SLHDSA` | Accumulate SLH-DSA signature result for threshold multisig |
| `OP_CHECKTEMPLATEVERIFY` | Enforce CTV template hash in P2MR leaves |
| `OP_CHECKSIGFROMSTACK` | Verify externally provided message signatures in P2MR leaves |

Reserved for future P2MR soft forks and intentionally left inactive today:

| Reserved Opcode | Current Meaning |
|---|---|
| `OP_CHECKSIG_FALCON` | P2MR `OP_SUCCESS` reservation for future Falcon checksig |
| `OP_CHECKSIGADD_FALCON` | P2MR `OP_SUCCESS` reservation for future Falcon multisig |
| `OP_CHECKSIGFROMSTACK_FALCON` | P2MR `OP_SUCCESS` reservation for future Falcon CSFS/oracle paths |

### Wallet Integration

- **Descriptor format**: `mr(<mldsa-key>,pk_slh(<slhdsa-key>))`, plus CTV/CSFS
  leaf forms `ctv(...)`, `ctv_pk(...)`, `csfs(...)`, and `csfs_pk(...)`
- **Multisig descriptors**: `mr(multi_pq(...))` and `mr(sortedmulti_pq(...))`
- **Timelocked multisig descriptors**: `mr(cltv_multi_pq(...))`,
  `mr(csv_multi_pq(...))`, `mr(ctv_multi_pq(...))`, plus sorted variants
- **Miniscript integration**: P2MR context supports PQ key and threshold fragments
- **HD derivation**: Purpose `87h` for P2MR descriptors
- **Relay policy**: P2MR-only enforcement with watch-only guardrails

For the full PQ specification and tutorials, see:
- [doc/btx-pqc-spec.md](btx-pqc-spec.md)
- [doc/btx-pq-multisig-spec.md](btx-pq-multisig-spec.md)
- [doc/btx-pq-multisig-tutorial.md](btx-pq-multisig-tutorial.md)
- [doc/btx-key-management-guide.md](btx-key-management-guide.md)
- [doc/falcon-softfork-readiness-analysis-2026-03-29.md](falcon-softfork-readiness-analysis-2026-03-29.md)

---

## Shielded Pool

BTX **had** a shielded transaction pool, active from genesis, using
lattice-based zero-knowledge proofs. **As of height 199300 the pool is
closed in both directions.** The remaining shielded balance is treated as
burned. Nodes past that height do not maintain shielded state, do not
accept shielded transactions, and do not run shielded proving or
verification as live work. Coinbase auto-shielding is inert on mainnet
past the close (`-autoshieldcoinbase` does not reopen the pool).

The shielded pool's value soundness is covered by a tiered formal-verification
suite — an accounting firewall (turnstile / supply floor / velocity cap), the
C-002 verifier-relation bindings (serial↔key and value/inflation), and a
reduction of forgery hardness to Module-SIS — with 21 machine-checked
obligations plus paper-rigorous proofs per tier. See
[formal-verification/PLAN.md](../formal-verification/PLAN.md) (run `python3
formal-verification/run_all.py`).

### Production Status

As of `2026-03-23`, the pre-sunset reset-chain launch architecture was:

- `DIRECT_SMILE` as the default direct `z_sendmany` backend,
- default direct ring size `8`, configurable up to `32` on the current wire
  surface via `-shieldedringsize`,
- wallet-built transparent deposit (`z_shieldcoinbase` and compatible
  coinbase-only `z_shieldfunds` sweeps after `61000`),
  fully shielded direct send, note merge, and mixed shielded-to-transparent
  unshield all running on the `v2_send` transaction family,
- shared-ring `BATCH_SMILE` ingress on the pre-sunset bridge-in path,
- full account-leaf payloads committed in registry state so future spend
  reconstruction comes from authenticated consensus data,
- lean consumed-leaf transaction witnesses on wire
  (`leaf_index + account_leaf_commitment + sibling_path`),
- egress, rebalance, and settlement flows aligned with the same shielded state
  model,
- legacy MatRiCT and receipt-backed ingress retained only as non-launch
  residual tooling.

Those pre-close sunset rules (block `125000` / `128000`) are historical.
**Height 199300 is the close:** both directions disabled, remaining
balance burned, no shielded state on nodes past that height.

The hard-fork launch protocol is final for this chain. Larger recursive CT
anonymity sets are not part of that protocol and are explicitly rejected by
prover and verifier instead of falling back to the old prototype multi-level CT
branch.

Current measured launch-surface figures on the pre-`61000` baseline surface are:

- headline mixed-L1 throughput at a `50/50` block-space split between
  direct `1x2 v2_send` and a canonical transparent `1-in/2-out` P2MR send:
  `3,263 tx/block`, about `36.26 TPS` at `90 s`
  (`199` shielded + `3,064` transparent)
- proofless deposit `v2_send` (prefork compatibility only; not part of the
  post-`61000` direct-send readiness surface): `19,172` bytes, `221 ms`
  sample build, `1,251 tx/block` (`13.90 TPS` at `90 s`)
- live wallet `1x2 v2_send`: `60,218` bytes, `22.71 s` sample wallet first-prove,
  `398 tx/block` at the 24 MB serialized cap.
- canonical redesign-report `1x2 v2_send`: `60,110` bytes,
  `51,099` proof bytes, `10.20 s` build, `304.26 ms` verify,
  `399 tx/block`.
- `2x2 v2_send`: `70,272` bytes, `61,091` proof bytes, `7.29 s` build,
  `481.09 ms` verify, `341 tx/block`.
- `2x4 v2_send`: `101,918` bytes, `84,111` proof bytes, `5.09 s` build,
  `538.55 ms` verify, `235 tx/block`.
- mixed unshield `v2_send` (prefork compatibility only; post-`61000` unshield
  moves to bridge/egress): `44,330` bytes, `10.88 s` sample build,
  `541 tx/block` (`6.01 TPS`)
- Smile ingress `63 leaves / 8 spends / 8 proof shards / 1 reserve`:
  `312,364` bytes, `281,622` proof bytes, `109.86 s` build,
  `5.69 s` verify, `76 tx/block`
  (`4,788` represented ingress leaves / block at the proven launch ceiling).
- `32-output v2_egress`: `470,168` bytes, `433` proof bytes,
  `463.14 ms` full pipeline, `9.99 ms` verify, `51 tx/block`
  (`1,632` represented outputs / block).
- representative rebalance / settlement capacity from the live netting report:
  - `32x95`: rebalance `38,073` bytes / `6,880` proof bytes /
    `2.63 ms` build / `0.36 ms` validate / `630 tx/block`
  - `64x99`: rebalance `75,753` bytes / `13,760` proof bytes /
    `6.22 ms` build / `0.63 ms` validate / `316 tx/block`
  - settlement anchors remain `433` proof bytes and scale to `2,400 tx/block`
    by shielded verify units

These are the current measured launch-surface figures for the reset-chain
Smile-default protocol. For the current architecture, readiness report, and
benchmark details, see
[doc/btx-shielded-production-status-2026-03-20.md](btx-shielded-production-status-2026-03-20.md).
For the completed genesis-reset launch checklist, see
[doc/btx-smile-v2-genesis-readiness-tracker-2026-03-20.md](btx-smile-v2-genesis-readiness-tracker-2026-03-20.md).
For the post-launch proof-size / TPS optimization workstream built on that
baseline, see
[doc/btx-smile-v2-optimization-tracker-2026-03-21.md](btx-smile-v2-optimization-tracker-2026-03-21.md)
and
[doc/btx-postlaunch-optimization-roadmap.md](btx-postlaunch-optimization-roadmap.md).
For the shielded hardening fork at `61000`, audit closeout, and remaining
security roadmap, see [doc/security/README.md](security/README.md).
For the transaction-family migration and mixed send benchmark details, see
[doc/btx-smile-v2-transaction-family-transition-2026-03-23.md](btx-smile-v2-transaction-family-transition-2026-03-23.md).
The mixed headline assumes a `24 MB` serialized block cap, `90 s` target block
time, `12 MB` reserved for direct `1x2 v2_send` at `60,218` bytes, and
`12 MB` reserved for a measured transparent `witness_v2_p2mr` send at
`3,916` bytes.

The shielded pool is built on lattice-based confidential transaction protocols
providing:

- **Confidential amounts**: Pedersen-style commitments hide transaction values
- **Ring signatures**: Each spend references a ring of decoy commitments,
  hiding the true input among decoys
- **Range proofs**: Prove output values are non-negative without revealing them
- **Balance proofs**: Cryptographic guarantee that inputs equal outputs plus fees
- **Nullifier-based double-spend prevention**: Each note produces a unique
  nullifier; the global nullifier set prevents replay

### Transaction Types

| Type | Description |
|---|---|
| **Shield** (transparent -> shielded) | Prefork compatibility deposit on proofless `v2_send`; post-`61000` general public-flow `V2_SEND` is retired, and all new shielded credits are disabled at the `125000` shielded sunset |
| **Unshield** (shielded -> transparent) | Prefork compatibility unshield on mixed `v2_send`; post-`61000` transparent settlement moves to explicit bridge/egress surfaces |
| **Fully shielded** (shielded -> shielded) | Transfer within the pool on post-fork `DIRECT_SMILE` `v2_send` |

### Auto-Shield Coinbase

Automatic coinbase shielding is disabled by default. If an operator explicitly
starts a pre-sunset test or compatibility node with `-autoshieldcoinbase=1`,
the wallet may sweep mature coinbase outputs before shielded pool credits are
disabled. At and after the configured pool-credit disable height (`125000` on
mainnet), the wallet auto-shield path is inert to avoid building transactions
consensus will reject.

```bash
# Default production behavior: leave auto-shield off.
btxd

# Historical/pre-sunset compatibility only.
btx-cli z_shieldcoinbase
```

### Shielded RPCs

| RPC | Description |
|---|---|
| `z_getnewaddress` | Generate a new shielded address |
| `z_listaddresses` | List all shielded addresses in the wallet |
| `z_getbalance` | Shielded balance with optional minimum confirmations |
| `z_gettotalbalance` | Combined transparent + shielded balance |
| `z_listunspent` | List unspent shielded notes |
| `z_sendmany` | Historical/pre-sunset shielded-recipient sends; after sunset, only strict transparent exits can be accepted |
| `z_shieldcoinbase` | Historical/pre-sunset mature coinbase shielding compatibility |
| `z_shieldfunds` | Historical/pre-sunset transparent shielding compatibility; after `61000`, limited to mature coinbase compatibility sweeps and disabled once new pool credits are disabled |
| `z_mergenotes` | Historical/pre-sunset note consolidation; disabled after the shielded sunset |
| `z_viewtransaction` | Decode shielded transaction details (with viewing keys) |
| `z_exportviewingkey` | Export KEM viewing key for auditors |
| `z_importviewingkey` | Import viewing key for watch-only monitoring |

### Selective Disclosure (View Grants)

Transactions can include **CViewGrant** entries that encrypt viewing keys to
designated auditors using ML-KEM. This allows selective transparency for
compliance or audit workflows without compromising privacy for other
participants. Up to 8 view grants per transaction.

For detailed setup and operations, see
[doc/btx-shielded-pool-guide.md](btx-shielded-pool-guide.md). For the
focused bridge view-grant production gate, see
[doc/btx-bridge-view-grants-readiness.md](btx-bridge-view-grants-readiness.md).

---

## Dandelion++ Transaction Relay

BTX implements **Dandelion++** (BIP 156), a privacy-enhancing protocol for
transaction relay that prevents adversaries from linking transactions to their
originating IP addresses.

### How It Works

1. **Stem phase**: The originating node sends the transaction to one randomly
   chosen peer. That peer forwards it to one more peer, creating a random walk
   (~10 hops expected).

2. **Fluff phase**: After stem relaying, a node probabilistically (10% per hop)
   transitions the transaction to standard diffusion relay, making it appear to
   originate from the fluff point.

| Parameter | Value |
|---|---|
| Activation Height | Block 250 000 |
| Service Flag | `NODE_DANDELION` (bit 30) |
| Epoch Interval | ~600 s |
| Stem Probability | 90% per hop |
| Relay Destinations | 2 outbound peers per epoch |
| Embargo Timer | Exponential, mean 39 s |

```bash
# Disable Dandelion++ (opt-out, default: enabled)
btxd -dandelion=0
```

For the full protocol specification, see
[doc/dandelion-pp-implementation-spec-v2.md](dandelion-pp-implementation-spec-v2.md).

---

## CTV + CSFS Covenants

P2MR includes covenant and oracle primitives:

- **CTV (`OP_CHECKTEMPLATEVERIFY`)**: Template-constrained spends for vaults
  and payment trees.
- **CSFS (`OP_CHECKSIGFROMSTACK`)**: Message-based oracle signatures (ML-DSA-44
  or SLH-DSA-128s) with optional spender CHECKSIG.
- **DoS hardening**: Explicit validation-weight charging for ML-DSA, SLH-DSA,
  and CSFS; 10,000-byte consensus caps for P2MR script elements.

L2 profile: Supported constructions include CTV vaults/payment trees and CSFS
delegation closes. `SIGHASH_ANYPREVOUT` (APO) is not implemented.

---

## Architecture

### Source Layout

```
src/
  matmul/               MatMul PoW implementation
    matmul_pow.h/cpp      Solve and verify functions
    field.h/cpp           Finite field arithmetic (F_{2^31 - 1})
    matrix.h/cpp          Matrix operations
    noise.h/cpp           Low-rank noise generation
    transcript.h/cpp      Canonical transcript and compression
  shielded/             Shielded pool core
    bundle.h/cpp          Shielded transaction bundles
    note.h/cpp            Note commitment and nullifier
    validation.h/cpp      Shielded proof verification
    ringct/               MatRiCT direct-spend fallback / failover proof system
    smile2/               SMILE v2 proving stack and launch-hardening work
    v2_bundle.h/cpp       Shielded v2 bundle implementation
    v2_ingress.h/cpp      Shielded v2 ingress proofs
    v2_egress.h/cpp       Shielded v2 egress proofs
    v2_proof.h/cpp        Shielded v2 proof verification
    bridge.h/cpp          Bridge operator helpers
  dandelion.h/cpp       Dandelion++ privacy relay
  libbitcoinpqc/        Post-quantum crypto library (ML-DSA + SLH-DSA)
  pqkey.h/cpp           PQ key generation, signing, verification
  script/pqm.h/cpp      P2MR Merkle hashing, proofs, script building
  consensus/params.h    Consensus parameters (MatMul, ASERT, P2MR, monetary)
  kernel/chainparams.cpp  Network-specific chain parameters
  primitives/block.h    Block header (extended for MatMul fields)
  pow.cpp/h             PoW verification and solving entry points
  validation.cpp        Block and transaction validation
  node/miner.cpp        Block template assembly
  wallet/
    shielded_wallet.h/cpp   Shielded key management, note scanning
    shielded_rpc.cpp        z_* RPC implementations
test/
  functional/           Python functional tests
  fuzz/                 Fuzz testing
scripts/
  build_btx.sh          Convenience build script
  test_btx_consensus.sh Consensus test gate
  test_btx_parallel.sh  Parallel test gate
doc/
  btx-matmul-pow-spec.md    MatMul PoW specification
  btx-pqc-spec.md           Post-quantum script profile
  btx-shielded-pool-guide.md Shielded pool operations guide
  btx-mining-ops.md          Mining operations runbook
```

### Key Differences from Bitcoin

1. **PoW**: MatMul PoW replaces SHA-256d. Block headers carry `nNonce64`,
   `matmul_digest`, `matmul_dim`, `seed_a`, `seed_b`.
2. **Post-quantum signatures**: Witness v2 P2MR outputs with ML-DSA-44 and
   SLH-DSA via `OP_CHECKSIG_MLDSA` / `OP_CHECKSIG_SLHDSA`.
3. **Shielded pool**: Lattice-based confidential transactions active from
   genesis, with new shielded credits disabled at the v0.32 sunset. Auto-shield
   is default-off and inert after the pool-credit disable height.
4. **Block time**: 90 s (vs. Bitcoin's 600 s).
5. **Difficulty**: ASERT per-block adjustment from block 0.
6. **Data limits**: BIP 110-style constraints restrict OP_RETURN to 83 bytes
   and scriptPubKey to 34 bytes, preventing inscription-style data.
7. **Halving**: Every 525 000 blocks with 20 BTX initial reward (same 21M cap).
8. **Address format**: HRP `btx`; P2MR `btx1z...`; shielded `btxs1...`.
9. **Dandelion++ relay**: Stem-then-fluff privacy relay (BIP 156) from block
   250 000.

### Upstream Reference

BTX was originally forked from Bitcoin Knots v29.2:
[Bitcoin Knots](https://github.com/bitcoinknots/bitcoin)

---

## Using BTX As A Service Primitive

The RPC surface also supports:

- Difficulty and challenge introspection for external products
- Useful-work rate limiting
- Spam prevention and abuse pricing
- AI endpoint admission control
- Layered "proof of AI" architectures where BTX gates access and a separate
  verifiable inference layer proves model execution
