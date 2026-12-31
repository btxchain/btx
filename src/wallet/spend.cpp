// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <algorithm>
#include <common/args.h>
#include <common/messages.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <interfaces/chain.h>
#include <node/types.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/pqm.h>
#include <script/sign.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <util/check.h>
#include <util/moneystr.h>
#include <util/overflow.h>
#include <util/rbf.h>
#include <util/trace.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/receive.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/transaction.h>
#include <wallet/wallet.h>

#include <cmath>
#include <functional>
#include <limits>

using common::StringForFeeReason;
using common::TransactionErrorString;
using interfaces::FoundBlock;
using node::TransactionError;

TRACEPOINT_SEMAPHORE(coin_selection, selected_coins);
TRACEPOINT_SEMAPHORE(coin_selection, normal_create_tx_internal);
TRACEPOINT_SEMAPHORE(coin_selection, attempting_aps_create_tx);
TRACEPOINT_SEMAPHORE(coin_selection, aps_create_tx_internal);

namespace wallet {
static constexpr size_t OUTPUT_GROUP_MAX_ENTRIES{100};

static int64_t MaxOutputGroupInputWeight(const CoinSelectionParams& params)
{
    const int64_t max_tx_weight{params.m_max_tx_weight.value_or(MAX_STANDARD_TX_WEIGHT)};
    const int64_t noinputs_weight{static_cast<int64_t>(params.tx_noinputs_size) * WITNESS_SCALE_FACTOR};
    return std::max<int64_t>(0, max_tx_weight - noinputs_weight);
}

static int64_t EstimatedOutputInputWeight(const COutput& output)
{
    // A selectable output with no size estimate must not make an APS group appear
    // weightless. P2MR is the largest normal wallet input and is a conservative
    // fallback for the other standard wallet script types as well.
    return output.input_bytes > 0 ? output.input_bytes * WITNESS_SCALE_FACTOR : GetMaximumStandardP2MRInputWeight();
}

static bool OutputGroupWouldOverflow(const CoinSelectionParams& params, size_t entries, int64_t weight, const COutput& next)
{
    if (entries == 0) return false;
    if (entries >= OUTPUT_GROUP_MAX_ENTRIES) return true;
    const int64_t next_weight{EstimatedOutputInputWeight(next)};
    return weight > MaxOutputGroupInputWeight(params) - next_weight;
}

/** Whether the descriptor represents, directly or not, a witness program. */
static bool IsSegwit(const Descriptor& desc) {
    if (const auto typ = desc.GetOutputType()) return *typ != OutputType::LEGACY;
    return false;
}

/** Whether to assume ECDSA signatures' will be high-r. */
static bool UseMaxSig(const std::optional<CTxIn>& txin, const CCoinControl* coin_control) {
    // Use max sig if watch only inputs were used or if this particular input is an external input
    // to ensure a sufficient fee is attained for the requested feerate.
    return coin_control && (coin_control->fAllowWatchOnly || (txin && coin_control->IsExternalSelected(txin->prevout)));
}

static std::unique_ptr<SigningProvider> GetSolvingProvider(const CWallet* wallet, const CCoinControl* coin_control, const CScript script_pubkey)
{
    auto providers = std::make_unique<MultiSigningProvider>();
    for (const auto spkman: wallet->GetScriptPubKeyMans(script_pubkey)) {
        providers->AddProvider(spkman->GetSolvingProvider(script_pubkey));
    }
    if (coin_control) {
        providers->AddProvider(std::make_unique<FlatSigningProvider>(coin_control->m_external_provider));
    }
    return providers;
}

/** Build a provider containing public P2MR solving data and cheap wallet PQ
 *  signing-key availability metadata. This never derives a private PQ key. */
static std::unique_ptr<SigningProvider> GetP2MRSigningProvider(
    const CWallet* wallet,
    const CCoinControl* coin_control,
    const CScript& script_pubkey)
{
    auto providers = std::make_unique<MultiSigningProvider>();
    for (ScriptPubKeyMan* spkman : wallet->GetScriptPubKeyMans(script_pubkey)) {
        if (const auto desc_spkman = dynamic_cast<DescriptorScriptPubKeyMan*>(spkman)) {
            if (auto provider = desc_spkman->GetP2MRSizingProvider(script_pubkey)) {
                providers->AddProvider(std::move(provider));
            }
        } else {
            if (auto provider = spkman->GetSolvingProvider(script_pubkey)) {
                providers->AddProvider(std::move(provider));
            }
        }
    }
    if (coin_control) {
        providers->AddProvider(std::make_unique<FlatSigningProvider>(coin_control->m_external_provider));
    }

    // A descriptor made of fixed pubkeys does not know that another descriptor of
    // this wallet holds the keys, while SignTransaction() and FillPSBT() use them.
    // Report them only when the wallet holds every key the script commits to. An
    // output another party can also spend (swap, escrow, shared multisig) is not
    // for automatic selection. The 32-byte hash of an HTLC or CTV leaf has the size
    // of an SLH-DSA pubkey and is held by nobody, so those outputs stay out too.
    std::vector<std::vector<unsigned char>> solutions;
    P2MRSpendData spenddata;
    if (Solver(script_pubkey, solutions) != TxoutType::WITNESS_V2_P2MR ||
        !providers->GetP2MRSpendData(WitnessV2P2MR{uint256{solutions[0]}}, spenddata)) {
        return providers;
    }
    const auto spkmans{wallet->GetAllScriptPubKeyMans()};
    auto other_keys{std::make_unique<FlatSigningProvider>()};
    for (const auto& [leaf, _] : spenddata.scripts) {
        const CScript script(leaf.begin(), leaf.end());
        CScript::const_iterator pc{script.begin()};
        opcodetype opcode;
        std::vector<unsigned char> push;
        while (script.GetOp(pc, opcode, push)) {
            if (push.size() != MLDSA44_PUBKEY_SIZE && push.size() != SLHDSA128S_PUBKEY_SIZE) continue;
            const PQAlgorithm algo{push.size() == MLDSA44_PUBKEY_SIZE ? PQAlgorithm::ML_DSA_44 : PQAlgorithm::SLH_DSA_128S};
            if (providers->HavePQSigningKey(push, algo)) continue;
            const bool held{std::any_of(spkmans.begin(), spkmans.end(), [&](const ScriptPubKeyMan* spkman) {
                const auto* desc_spkman{dynamic_cast<const DescriptorScriptPubKeyMan*>(spkman)};
                return desc_spkman && desc_spkman->HasCachedPQSigningKey(algo, push);
            })};
            if (!held) return providers;
            other_keys->pq_signing_key_availability.insert(push);
        }
    }
    if (!other_keys->pq_signing_key_availability.empty()) providers->AddProvider(std::move(other_keys));
    return providers;
}

/** Get the size of an input (in witness units) once it's signed.
 *
 * @param desc The output script descriptor of the coin spent by this input.
 * @param txin Optionally the txin to estimate the size of. Used to determine the size of ECDSA signatures.
 * @param coin_control Information about the context to determine the size of ECDSA signatures.
 * @param tx_is_segwit Whether the transaction has at least a single input spending a segwit coin.
 * @param can_grind_r Whether the signer will be able to grind the R of the signature.
 */
static std::optional<int64_t> MaxInputWeight(const Descriptor& desc, const std::optional<CTxIn>& txin,
                                             const CCoinControl* coin_control, const bool tx_is_segwit,
                                             const bool can_grind_r) {
    if (const auto sat_weight = desc.MaxSatisfactionWeight(!can_grind_r || UseMaxSig(txin, coin_control))) {
        if (const auto elems_count = desc.MaxSatisfactionElems()) {
            const bool is_segwit = IsSegwit(desc);
            // Account for the size of the scriptsig and the number of elements on the witness stack. Note
            // that if any input in the transaction is spending a witness program, we need to specify the
            // witness stack size for every input regardless of whether it is segwit itself.
            // NOTE: this also works in case of mixed scriptsig-and-witness such as in p2sh-wrapped segwit v0
            // outputs. In this case the size of the scriptsig length will always be one (since the redeemScript
            // is always a push of the witness program in this case, which is smaller than 253 bytes).
            const int64_t scriptsig_len = is_segwit ? 1 : GetSizeOfCompactSize(*sat_weight / WITNESS_SCALE_FACTOR);
            const int64_t witstack_len = is_segwit ? GetSizeOfCompactSize(*elems_count) : (tx_is_segwit ? 1 : 0);
            // previous txid + previous vout + sequence + scriptsig len + witstack size + scriptsig or witness
            // NOTE: sat_weight already accounts for the witness discount accordingly.
            return (32 + 4 + 4 + scriptsig_len) * WITNESS_SCALE_FACTOR + witstack_len + *sat_weight;
        }
    }

    return {};
}

static bool IsP2MROutput(const CScript& script_pubkey)
{
    std::vector<std::vector<unsigned char>> solutions;
    return Solver(script_pubkey, solutions) == TxoutType::WITNESS_V2_P2MR;
}

static bool AllowWatchOnlyP2MRSizingFallback(
    const CCoinControl* coin_control, const COutPoint& outpoint)
{
    // Descriptor wallets classify a known descriptor as spendable even when
    // it contains no private keys, so IsMine() cannot distinguish this case.
    // Only an explicit watch-only funding request, or an external input that
    // the caller selected and whose signer is not this wallet, may use the
    // conservative structural maximum when no locally signable P2MR path is
    // available.
    return coin_control && (coin_control->fAllowWatchOnly || coin_control->IsExternalSelected(outpoint));
}

int CalculateMaximumSignedInputSize(const CTxOut& txout, const COutPoint outpoint, const SigningProvider* provider, bool can_grind_r, const CCoinControl* coin_control, unsigned int bytes_per_sigop)
{
    if (!provider) return -1;

    if (IsP2MROutput(txout.scriptPubKey)) {
        int64_t sigop_cost{0};
        if (coin_control) {
            if (const auto leaf = coin_control->GetP2MRLeaf(outpoint)) {
                const auto weight{CalculateSpecificP2MRLeafInputWeight(
                    txout.scriptPubKey, *provider, leaf->index, leaf->script,
                    coin_control->m_preferred_pq_signing_algo,
                    AllowWatchOnlyP2MRSizingFallback(coin_control, outpoint), &sigop_cost)};
                return weight ? static_cast<int>(GetVirtualTransactionSize(*weight, sigop_cost, bytes_per_sigop)) : -1;
            }
        }
        if (!HasGenericP2MRSigningPath(txout.scriptPubKey, *provider)) return -1;
        const auto weight{CalculateMaximumP2MRInputWeight(txout.scriptPubKey, *provider, &sigop_cost)};
        return weight ? static_cast<int>(GetVirtualTransactionSize(*weight, sigop_cost, bytes_per_sigop)) : -1;
    }
    if (coin_control && coin_control->GetP2MRLeaf(outpoint)) return -1;

    if (const auto desc = InferDescriptor(txout.scriptPubKey, *provider)) {
        if (const auto weight = MaxInputWeight(*desc, CTxIn{outpoint}, coin_control, true, can_grind_r)) {
            return static_cast<int>(GetVirtualTransactionSize(*weight, 0, 0));
        }
    }

    return -1;
}

/** Bytes per sigop that relay policy charges, so that fee sizing matches the
 *  mempool's sigop-adjusted virtual size. */
static unsigned int BytesPerSigOp(const CWallet* wallet)
{
    return wallet && wallet->HaveChain() ? wallet->chain().bytesPerSigOp() : DEFAULT_BYTES_PER_SIGOP;
}

int CalculateMaximumSignedInputSize(const CTxOut& txout, const CWallet* wallet, const CCoinControl* coin_control)
{
    return CalculateMaximumSignedInputSize(txout, COutPoint(), wallet, coin_control);
}

/** If selected_leaf is set, it receives the P2MR leaf the wallet would sign with.
 *  It stays empty when no leaf was picked for the size. */
static int CalculateMaximumSignedInputSize(const CTxOut& txout, const COutPoint& outpoint, const CWallet* wallet,
                                           const CCoinControl* coin_control, std::vector<unsigned char>* selected_leaf)
{
    if (IsP2MROutput(txout.scriptPubKey)) {
        const auto signing_provider{GetP2MRSigningProvider(wallet, coin_control, txout.scriptPubKey)};
        int64_t sigop_cost{0};
        if (coin_control) {
            if (const auto leaf = coin_control->GetP2MRLeaf(outpoint)) {
                if (const auto weight = CalculateSpecificP2MRLeafInputWeight(
                        txout.scriptPubKey, *signing_provider, leaf->index, leaf->script,
                        coin_control->m_preferred_pq_signing_algo,
                        AllowWatchOnlyP2MRSizingFallback(coin_control, outpoint), &sigop_cost)) {
                    return static_cast<int>(GetVirtualTransactionSize(*weight, sigop_cost, BytesPerSigOp(wallet)));
                }
                return -1;
            }
        }
        if (const auto weight = CalculateSelectedP2MRInputWeight(
                txout.scriptPubKey,
                *signing_provider,
                coin_control ? coin_control->m_preferred_pq_signing_algo : std::nullopt,
                &sigop_cost, selected_leaf)) {
            // Per input, max(weight, sigops * bytes_per_sigop) is an upper bound
            // on this input's share of the sigop-adjusted transaction vsize.
            return static_cast<int>(GetVirtualTransactionSize(*weight, sigop_cost, BytesPerSigOp(wallet)));
        }
        if (AllowWatchOnlyP2MRSizingFallback(coin_control, outpoint) &&
            HasGenericP2MRSigningPath(txout.scriptPubKey, *signing_provider)) {
            if (const auto weight = CalculateMaximumP2MRInputWeight(txout.scriptPubKey, *signing_provider, &sigop_cost)) {
                return static_cast<int>(GetVirtualTransactionSize(*weight, sigop_cost, BytesPerSigOp(wallet)));
            }
        }
        return -1;
    }
    if (coin_control && coin_control->GetP2MRLeaf(outpoint)) return -1;
    const std::unique_ptr<SigningProvider> provider = GetSolvingProvider(wallet, coin_control, txout.scriptPubKey);
    return CalculateMaximumSignedInputSize(txout, COutPoint(), provider.get(), wallet->CanGrindR(), coin_control);
}

int CalculateMaximumSignedInputSize(const CTxOut& txout, const COutPoint& outpoint, const CWallet* wallet, const CCoinControl* coin_control)
{
    return CalculateMaximumSignedInputSize(txout, outpoint, wallet, coin_control, /*selected_leaf=*/nullptr);
}

/** Whether a transaction in the next block can spend this output through a leaf
 *  with the given timelock. Follows IsFinalTx() and CalculateSequenceLocks(). */
static bool IsP2MRTimelockMature(const CWallet& wallet, const CWalletTx& wtx, const P2MRLeafTimelock& timelock)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!timelock.cltv && !timelock.csv) return true;

    const int tip_height{wallet.GetLastBlockHeight()};
    const auto median_time_past = [&](int height) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet) -> std::optional<int64_t> {
        int64_t mtp{0};
        if (!wallet.chain().findAncestorByHeight(wallet.GetLastBlockHash(), std::max(height, 0), interfaces::FoundBlock().mtpTime(mtp))) return std::nullopt;
        return mtp;
    };

    if (timelock.cltv) {
        if (*timelock.cltv < LOCKTIME_THRESHOLD) {
            if (*timelock.cltv > tip_height) return false;
        } else {
            const auto tip_mtp{median_time_past(tip_height)};
            if (!tip_mtp || *timelock.cltv >= *tip_mtp) return false;
        }
    }
    if (timelock.csv) {
        const uint32_t sequence{static_cast<uint32_t>(*timelock.csv)};
        const int64_t value{sequence & CTxIn::SEQUENCE_LOCKTIME_MASK};
        const auto* conf{wtx.state<TxStateConfirmed>()};
        // An unconfirmed output counts as confirmed in the next block.
        const int coin_height{conf ? conf->confirmed_block_height : tip_height + 1};
        if (sequence & CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG) {
            const auto tip_mtp{median_time_past(tip_height)};
            const auto coin_mtp{median_time_past(coin_height - 1)};
            if (!tip_mtp || !coin_mtp) return false;
            if (*coin_mtp + (value << CTxIn::SEQUENCE_LOCKTIME_GRANULARITY) - 1 >= *tip_mtp) return false;
        } else if (coin_height + value - 1 > tip_height) {
            return false;
        }
    }
    return true;
}

/** Infer a descriptor for the given output script. */
static std::unique_ptr<Descriptor> GetDescriptor(const CWallet* wallet, const CCoinControl* coin_control,
                                                 const CScript script_pubkey)
{
    const std::unique_ptr<SigningProvider> provider = GetSolvingProvider(wallet, coin_control, script_pubkey);
    return InferDescriptor(script_pubkey, *provider);
}

/** Sigop cost of an input whose weight the caller provided. A weight says nothing about
 *  sigops, and relay policy charges a P2MR spend for whichever is larger, so take the
 *  sigops from the leaf this wallet would sign with, or else from the known leaves. */
static int64_t GetSigOpsForProvidedWeight(const CWallet& wallet, const CCoinControl& coin_control,
                                          const COutPoint& outpoint, const CScript& script_pubkey)
{
    if (const auto sigops = coin_control.GetInputSigOps(outpoint)) return *sigops;
    if (!IsP2MROutput(script_pubkey)) return 0;
    const auto provider{GetP2MRSigningProvider(&wallet, &coin_control, script_pubkey)};
    int64_t sigop_cost{0};
    if (const auto leaf = coin_control.GetP2MRLeaf(outpoint)) {
        return CalculateSpecificP2MRLeafInputWeight(script_pubkey, *provider, leaf->index, leaf->script,
                                                    coin_control.m_preferred_pq_signing_algo,
                                                    /*allow_watch_only=*/true, &sigop_cost) ? sigop_cost : 0;
    }
    if (CalculateSelectedP2MRInputWeight(script_pubkey, *provider, coin_control.m_preferred_pq_signing_algo, &sigop_cost)) return sigop_cost;
    if (HasGenericP2MRSigningPath(script_pubkey, *provider) &&
        CalculateMaximumP2MRInputWeight(script_pubkey, *provider, &sigop_cost)) return sigop_cost;
    return 0;
}

/** Infer the maximum size of this input after it will be signed. */
static std::optional<int64_t> GetSignedTxinWeight(const CWallet* wallet, const CCoinControl* coin_control,
                                                  const CTxIn& txin, const CTxOut& txo, const bool tx_is_segwit,
                                                  const bool can_grind_r, int64_t& sigop_cost)
{
    sigop_cost = 0;
    // If weight was provided, use that.
    std::optional<int64_t> weight;
    if (coin_control && (weight = coin_control->GetInputWeight(txin.prevout))) {
        sigop_cost = GetSigOpsForProvidedWeight(*wallet, *coin_control, txin.prevout, txo.scriptPubKey);
        return weight.value();
    }

    if (IsP2MROutput(txo.scriptPubKey)) {
        const auto signing_provider{GetP2MRSigningProvider(wallet, coin_control, txo.scriptPubKey)};
        if (coin_control) {
            if (const auto leaf = coin_control->GetP2MRLeaf(txin.prevout)) {
                return CalculateSpecificP2MRLeafInputWeight(
                    txo.scriptPubKey, *signing_provider, leaf->index, leaf->script,
                    coin_control->m_preferred_pq_signing_algo,
                    AllowWatchOnlyP2MRSizingFallback(coin_control, txin.prevout), &sigop_cost);
            }
        }
        if (const auto selected_weight = CalculateSelectedP2MRInputWeight(
                txo.scriptPubKey,
                *signing_provider,
                coin_control ? coin_control->m_preferred_pq_signing_algo : std::nullopt,
                &sigop_cost)) {
            return selected_weight;
        }
        if (AllowWatchOnlyP2MRSizingFallback(coin_control, txin.prevout) &&
            HasGenericP2MRSigningPath(txo.scriptPubKey, *signing_provider)) {
            const auto maximum_weight = CalculateMaximumP2MRInputWeight(txo.scriptPubKey, *signing_provider, &sigop_cost);
            if (!maximum_weight) return {};
            return maximum_weight;
        }
        return {};
    }
    if (coin_control && coin_control->GetP2MRLeaf(txin.prevout)) return {};

    // Otherwise, use the maximum satisfaction size provided by the descriptor.
    std::unique_ptr<Descriptor> desc{GetDescriptor(wallet, coin_control, txo.scriptPubKey)};
    if (desc) {
        if (const auto weight = MaxInputWeight(*desc, {txin}, coin_control, tx_is_segwit, can_grind_r)) {
            return weight;
        }
    }

    return {};
}

// txouts needs to be in the order of tx.vin
TxSize CalculateMaximumSignedTxSize(const CTransaction &tx, const CWallet *wallet, const std::vector<CTxOut>& txouts, const CCoinControl* coin_control)
{
    // version + nLockTime + input count + output count
    int64_t weight = (4 + 4 + GetSizeOfCompactSize(tx.vin.size()) + GetSizeOfCompactSize(tx.vout.size())) * WITNESS_SCALE_FACTOR;
    // Whether any input spends a witness program. Necessary to run before the next loop over the
    // inputs in order to accurately compute the compactSize length for the witness data per input.
    bool is_segwit = std::any_of(txouts.begin(), txouts.end(), [&](const CTxOut& txo) {
        std::unique_ptr<Descriptor> desc{GetDescriptor(wallet, coin_control, txo.scriptPubKey)};
        if (desc) return IsSegwit(*desc);
        return false;
    });
    // Segwit marker and flag
    if (is_segwit) weight += 2;

    // Add the size of the transaction outputs.
    for (const auto& txo : tx.vout) weight += GetSerializeSize(txo) * WITNESS_SCALE_FACTOR;

    // Add the size of the transaction inputs as if they were signed.
    int64_t sigop_cost{0};
    for (uint32_t i = 0; i < txouts.size(); i++) {
        int64_t txin_sigop_cost{0};
        const auto txin_weight = GetSignedTxinWeight(wallet, coin_control, tx.vin[i], txouts[i], is_segwit, wallet->CanGrindR(), txin_sigop_cost);
        if (!txin_weight) return TxSize{-1, -1};
        assert(*txin_weight > -1);
        weight += *txin_weight;
        sigop_cost += txin_sigop_cost;
    }

    // P2MR PQ signature checks are charged far more sigops than ECDSA ones
    // (an SLH-DSA checksig alone is 500 * 20 = 10,000 vbytes under default
    // policy), so the mempool vsize of a P2MR spend is often set by its sigops,
    // not its weight. Size the fee for the same vsize the mempool will use.
    return TxSize{GetVirtualTransactionSize(weight, sigop_cost, BytesPerSigOp(wallet)), weight, sigop_cost};
}

TxSize CalculateMaximumSignedTxSize(const CTransaction &tx, const CWallet *wallet, const CCoinControl* coin_control)
{
    std::vector<CTxOut> txouts;
    // Look up the inputs. The inputs are either in the wallet, or in coin_control.
    for (const CTxIn& input : tx.vin) {
        const auto mi = wallet->mapWallet.find(input.prevout.hash);
        // Can not estimate size without knowing the input details
        if (mi != wallet->mapWallet.end()) {
            assert(input.prevout.n < mi->second.tx->vout.size());
            txouts.emplace_back(mi->second.tx->vout.at(input.prevout.n));
        } else if (coin_control) {
            const auto& txout{coin_control->GetExternalOutput(input.prevout)};
            if (!txout) return TxSize{-1, -1};
            txouts.emplace_back(*txout);
        } else {
            return TxSize{-1, -1};
        }
    }
    return CalculateMaximumSignedTxSize(tx, wallet, txouts, coin_control);
}

size_t CoinsResult::Size() const
{
    size_t size{0};
    for (const auto& it : coins) {
        size += it.second.size();
    }
    return size;
}

std::vector<COutput> CoinsResult::All() const
{
    std::vector<COutput> all;
    all.reserve(coins.size());
    for (const auto& it : coins) {
        all.insert(all.end(), it.second.begin(), it.second.end());
    }
    return all;
}

void CoinsResult::Clear() {
    coins.clear();
}

void CoinsResult::Erase(const std::unordered_set<COutPoint, SaltedOutpointHasher>& coins_to_remove)
{
    for (auto& coin_entry : coins) {
        auto& vec = coin_entry.second;
        auto remove_it = std::remove_if(vec.begin(), vec.end(), [&](const COutput& coin) {
            // remove it if it's on the set
            if (coins_to_remove.count(coin.outpoint) == 0) return false;

            // update cached amounts
            total_amount -= coin.txout.nValue;
            if (coin.HasEffectiveValue() && total_effective_amount.has_value()) {
                total_effective_amount = *total_effective_amount - coin.GetEffectiveValue();
            }
            return true;
        });
        vec.erase(remove_it, vec.end());
    }
}

void CoinsResult::Shuffle(FastRandomContext& rng_fast)
{
    for (auto& it : coins) {
        std::shuffle(it.second.begin(), it.second.end(), rng_fast);
    }
}

void CoinsResult::Add(OutputType type, const COutput& out)
{
    coins[type].emplace_back(out);
    total_amount += out.txout.nValue;
    if (out.HasEffectiveValue()) {
        total_effective_amount = total_effective_amount.has_value() ?
                *total_effective_amount + out.GetEffectiveValue() : out.GetEffectiveValue();
    }
}

static OutputType GetOutputType(TxoutType type, bool is_from_p2sh)
{
    switch (type) {
        case TxoutType::WITNESS_V2_P2MR:
            return OutputType::P2MR;
        case TxoutType::WITNESS_V1_TAPROOT:
            return OutputType::BECH32M;
        case TxoutType::WITNESS_V0_KEYHASH:
        case TxoutType::WITNESS_V0_SCRIPTHASH:
            if (is_from_p2sh) return OutputType::P2SH_SEGWIT;
            else return OutputType::BECH32;
        case TxoutType::SCRIPTHASH:
        case TxoutType::PUBKEYHASH:
            return OutputType::LEGACY;
        default:
            return OutputType::UNKNOWN;
    }
}

// Fetch and validate the coin control selected inputs.
// Coins could be internal (from the wallet) or external.
util::Result<PreSelectedInputs> FetchSelectedInputs(const CWallet& wallet, const CCoinControl& coin_control,
                                            const CoinSelectionParams& coin_selection_params)
{
    PreSelectedInputs result;
    const bool can_grind_r = wallet.CanGrindR();
    const auto selected_inputs{coin_control.ListSelected()};
    const auto map_of_bump_fees = wallet.chain().calculateIndividualBumpFees(selected_inputs, coin_selection_params.m_effective_feerate);
    if (map_of_bump_fees.empty() && !selected_inputs.empty()) {
        return util::Error{_("Failed to calculate bump fees, because unconfirmed UTXOs depend on enormous cluster of unconfirmed transactions.")};
    }
    for (const COutPoint& outpoint : selected_inputs) {
        int64_t input_bytes = coin_control.GetInputWeight(outpoint).value_or(-1);
        CTxOut txout;
        if (auto ptr_wtx = wallet.GetWalletTx(outpoint.hash)) {
            // Clearly invalid input, fail
            if (ptr_wtx->tx->vout.size() <= outpoint.n) {
                return util::Error{strprintf(_("Invalid pre-selected input %s"), outpoint.ToString())};
            }
            txout = ptr_wtx->tx->vout.at(outpoint.n);
            if (input_bytes == -1) {
                input_bytes = CalculateMaximumSignedInputSize(txout, outpoint, &wallet, &coin_control);
            }
        } else {
            // The input is external. We did not find the tx in mapWallet.
            const auto out{coin_control.GetExternalOutput(outpoint)};
            if (!out) {
                return util::Error{strprintf(_("Not found pre-selected input %s"), outpoint.ToString())};
            }

            txout = *out;
        }

        if (coin_control.GetInputWeight(outpoint)) {
            const int64_t sigop_cost{GetSigOpsForProvidedWeight(wallet, coin_control, outpoint, txout.scriptPubKey)};
            input_bytes = GetVirtualTransactionSize(input_bytes, sigop_cost, BytesPerSigOp(&wallet));
        }

        if (input_bytes == -1) {
            input_bytes = CalculateMaximumSignedInputSize(txout, outpoint, &coin_control.m_external_provider, can_grind_r, &coin_control, BytesPerSigOp(&wallet));
        }

        if (input_bytes == -1) {
            return util::Error{strprintf(_("Not solvable pre-selected input %s"), outpoint.ToString())}; // Not solvable, can't estimate size for fee
        }

        /* Set some defaults for depth, spendable, solvable, safe, time, and from_me as these don't matter for preset inputs since no selection is being done. */
        COutput output(outpoint, txout, /*depth=*/ 0, input_bytes, /*spendable=*/ true, /*solvable=*/ true, /*safe=*/ true, /*time=*/ 0, /*from_me=*/ false, coin_selection_params.m_effective_feerate);
        output.ApplyBumpFee(map_of_bump_fees.at(output.outpoint));
        result.Insert(output, coin_selection_params.m_subtract_fee_outputs);
    }
    return result;
}

util::Result<CoinsResult> AvailableCoins(const CWallet& wallet,
                                         const CCoinControl* coinControl,
                                         std::optional<CFeeRate> feerate,
                                         const CoinFilterParams& params)
{
    AssertLockHeld(wallet.cs_wallet);

    CoinsResult result;
    // Either the WALLET_FLAG_AVOID_REUSE flag is not set (in which case we always allow), or we default to avoiding, and only in the case where
    // a coin control object is provided, and has the avoid address reuse flag set to false, do we allow already used addresses
    bool allow_used_addresses = !wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE) || (coinControl && !coinControl->m_avoid_address_reuse);
    const int min_depth = {coinControl ? coinControl->m_min_depth : DEFAULT_MIN_DEPTH};
    const int max_depth = {coinControl ? coinControl->m_max_depth : DEFAULT_MAX_DEPTH};
    const bool only_safe = {coinControl ? !coinControl->m_include_unsafe_inputs : true};
    const bool segwit_inputs_only = {coinControl ? coinControl->m_segwit_inputs_only : false};
    std::vector<COutPoint> outpoints;
    // Reused destinations can have thousands of UTXOs. Cache the metadata-only
    // P2MR estimate per script so coin enumeration remains O(unique scripts)
    // rather than repeating descriptor/private-key expansion per output.
    struct P2MRInputEstimate {
        int input_bytes{-1};
        P2MRLeafTimelock timelock;
        bool reserved_contract{false};
    };
    std::map<CScript, P2MRInputEstimate> p2mr_input_cache;

    std::set<uint256> trusted_parents;
    for (const auto& entry : wallet.mapWallet)
    {
        const uint256& txid = entry.first;
        const CWalletTx& wtx = entry.second;

        if (wallet.IsTxImmatureCoinBase(wtx) && !params.include_immature_coinbase)
            continue;

        int nDepth = wallet.GetTxDepthInMainChain(wtx);
        if (nDepth < 0)
            continue;

        // We should not consider coins which aren't at least in our mempool
        // It's possible for these to be conflicted via ancestors which we may never be able to detect
        if (nDepth == 0 && !wtx.InMempool())
            continue;

        bool safeTx = CachedTxIsTrusted(wallet, wtx, trusted_parents);

        // We should not consider coins from transactions that are replacing
        // other transactions.
        //
        // Example: There is a transaction A which is replaced by bumpfee
        // transaction B. In this case, we want to prevent creation of
        // a transaction B' which spends an output of B.
        //
        // Reason: If transaction A were initially confirmed, transactions B
        // and B' would no longer be valid, so the user would have to create
        // a new transaction C to replace B'. However, in the case of a
        // one-block reorg, transactions B' and C might BOTH be accepted,
        // when the user only wanted one of them. Specifically, there could
        // be a 1-block reorg away from the chain where transactions A and C
        // were accepted to another chain where B, B', and C were all
        // accepted.
        if (nDepth == 0 && wtx.mapValue.count("replaces_txid")) {
            safeTx = false;
        }

        // Similarly, we should not consider coins from transactions that
        // have been replaced. In the example above, we would want to prevent
        // creation of a transaction A' spending an output of A, because if
        // transaction B were initially confirmed, conflicting with A and
        // A', we wouldn't want to the user to create a transaction D
        // intending to replace A', but potentially resulting in a scenario
        // where A, A', and D could all be accepted (instead of just B and
        // D, or just A and A' like the user would want).
        if (nDepth == 0 && wtx.mapValue.count("replaced_by_txid")) {
            safeTx = false;
        }

        if (only_safe && !safeTx) {
            continue;
        }

        if (nDepth < min_depth || nDepth > max_depth) {
            continue;
        }

        bool tx_from_me = CachedTxIsFromMe(wallet, wtx, ISMINE_ALL);

        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            const CTxOut& output = wtx.tx->vout[i];
            const COutPoint outpoint(Txid::FromUint256(txid), i);

            if (output.nValue < params.min_amount || output.nValue > params.max_amount)
                continue;

            // Skip manually selected coins (the caller can fetch them directly)
            if (coinControl && coinControl->HasSelected() && coinControl->IsSelected(outpoint))
                continue;

            if (wallet.IsLockedCoin(outpoint) && params.skip_locked)
                continue;

            if (wallet.IsSpent(outpoint))
                continue;

            isminetype mine = wallet.IsMine(output);

            if (mine == ISMINE_NO) {
                continue;
            }

            if (!allow_used_addresses && wallet.IsSpentKey(output.scriptPubKey)) {
                continue;
            }

            const bool is_p2mr{IsP2MROutput(output.scriptPubKey)};
            std::unique_ptr<SigningProvider> provider;
            if (!is_p2mr) provider = wallet.GetSolvingProvider(output.scriptPubKey);

            if (segwit_inputs_only && !is_p2mr) {
                if (provider) {
                    if (!IsSegWitOutput(*provider, output.scriptPubKey)) continue;
                } else {
                    int witness_ver;
                    std::vector<unsigned char> witness_prog;
                    if (!output.scriptPubKey.IsWitnessProgram(witness_ver, witness_prog)) continue;
                }
            }

            int input_bytes{-1};
            bool timelock_mature{true};
            bool reserved_contract{false};
            if (is_p2mr) {
                auto [it, inserted] = p2mr_input_cache.try_emplace(output.scriptPubKey);
                if (inserted) {
                    std::vector<unsigned char> leaf;
                    it->second.input_bytes = CalculateMaximumSignedInputSize(output, COutPoint(), &wallet, coinControl, &leaf);
                    it->second.timelock = GetP2MRLeafTimelock(leaf);
                    const auto signing_provider{GetP2MRSigningProvider(&wallet, coinControl, output.scriptPubKey)};
                    it->second.reserved_contract = signing_provider &&
                        IsP2MRReservedContractOutput(output.scriptPubKey, *signing_provider);
                }
                input_bytes = it->second.input_bytes;
                timelock_mature = IsP2MRTimelockMature(wallet, wtx, it->second.timelock);
                reserved_contract = it->second.reserved_contract;
            } else {
                input_bytes = CalculateMaximumSignedInputSize(output, &wallet, coinControl);
            }
            // Because CalculateMaximumSignedInputSize infers a solvable descriptor to get the satisfaction size,
            // it is safe to assume that this input is solvable if input_bytes is greater than -1.
            bool solvable = input_bytes > -1;
            // A descriptor can own the keys committed by a specialized P2MR
            // leaf while still lacking the message, preimage, or transaction
            // template needed by the generic wallet signer. Do not offer such
            // coins to automatic selection merely because IsMine reports the
            // descriptor's keys as spendable.
            bool spendable = (((mine & ISMINE_SPENDABLE) != ISMINE_NO) && (!is_p2mr || solvable)) ||
                             (((mine & ISMINE_WATCH_ONLY) != ISMINE_NO) &&
                              (coinControl && coinControl->fAllowWatchOnly && solvable));
            // The leaf the wallet would sign with can still be timelocked, for
            // example the refund path of a running swap. A transaction spending it
            // now would be non-final: stored in the wallet, but not broadcast.
            if (!timelock_mature) spendable = false;
            // After that lock matures the refund leaf is an ordinary CLTV
            // checksig, so a seed descriptor that holds the refund key would
            // otherwise offer the swap, escrow, or HTLC to sendtoaddress.
            // Keep those coins for a caller-selected input.
            if (reserved_contract) spendable = false;

            // Filter by spendable outputs only
            if (!spendable && params.only_spendable) continue;

            // Obtain script type
            std::vector<std::vector<uint8_t>> script_solutions;
            TxoutType type = Solver(output.scriptPubKey, script_solutions);

            // If the output is P2SH and solvable, we want to know if it is
            // a P2SH (legacy) or one of P2SH-P2WPKH, P2SH-P2WSH (P2SH-Segwit). We can determine
            // this from the redeemScript. If the output is not solvable, it will be classified
            // as a P2SH (legacy), since we have no way of knowing otherwise without the redeemScript
            bool is_from_p2sh{false};
            if (type == TxoutType::SCRIPTHASH && solvable) {
                CScript script;
                if (!provider->GetCScript(CScriptID(uint160(script_solutions[0])), script)) continue;
                type = Solver(script, script_solutions);
                is_from_p2sh = true;
            }

            result.Add(GetOutputType(type, is_from_p2sh),
                       COutput(outpoint, output, nDepth, input_bytes, spendable, solvable, safeTx, wtx.GetTxTime(), tx_from_me, feerate));

            outpoints.push_back(outpoint);

            // Checks the sum amount of all UTXO's.
            if (params.min_sum_amount != MAX_MONEY) {
                if (result.GetTotalAmount() >= params.min_sum_amount) {
                    return result;
                }
            }

            // Checks the maximum number of UTXO's.
            if (params.max_count > 0 && result.Size() >= params.max_count) {
                return result;
            }
        }
    }

    if (feerate.has_value()) {
        const auto map_of_bump_fees = wallet.chain().calculateIndividualBumpFees(outpoints, feerate.value());
        if (map_of_bump_fees.empty() && !outpoints.empty()) {
            return util::Error{_("Failed to calculate bump fees, because unconfirmed UTXOs depend on enormous cluster of unconfirmed transactions.")};
        }

        for (auto& [_, outputs] : result.coins) {
            for (auto& output : outputs) {
                output.ApplyBumpFee(map_of_bump_fees.at(output.outpoint));
            }
        }
    }

    return result;
}

CoinsResult AvailableCoinsListUnspent(const CWallet& wallet, const CCoinControl* coinControl, CoinFilterParams params)
{
    params.only_spendable = false;
    return *Assert(AvailableCoins(wallet, coinControl, /*feerate=*/ std::nullopt, params));
}

const CTxOut& FindNonChangeParentOutput(const CWallet& wallet, const COutPoint& outpoint)
{
    AssertLockHeld(wallet.cs_wallet);
    const CWalletTx* wtx{Assert(wallet.GetWalletTx(outpoint.hash))};

    const CTransaction* ptx = wtx->tx.get();
    int n = outpoint.n;
    while (OutputIsChange(wallet, ptx->vout[n]) && ptx->vin.size() > 0) {
        const COutPoint& prevout = ptx->vin[0].prevout;
        const CWalletTx* it = wallet.GetWalletTx(prevout.hash);
        if (!it || it->tx->vout.size() <= prevout.n ||
            !wallet.IsMine(it->tx->vout[prevout.n])) {
            break;
        }
        ptx = it->tx.get();
        n = prevout.n;
    }
    return ptx->vout[n];
}

std::map<CTxDestination, std::vector<COutput>> ListCoins(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    std::map<CTxDestination, std::vector<COutput>> result;

    CCoinControl coin_control;
    // Include watch-only for LegacyScriptPubKeyMan wallets without private keys
    coin_control.fAllowWatchOnly = wallet.GetLegacyScriptPubKeyMan() && wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    CoinFilterParams coins_params;
    coins_params.only_spendable = false;
    coins_params.skip_locked = false;
    for (const COutput& coin : Assert(AvailableCoins(wallet, &coin_control, /*feerate=*/std::nullopt, coins_params))->All()) {
        CTxDestination address;
        if ((coin.spendable || (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) && coin.solvable))) {
            if (!ExtractDestination(FindNonChangeParentOutput(wallet, coin.outpoint).scriptPubKey, address)) {
                // For backwards compatibility, we convert P2PK output scripts into PKHash destinations
                if (auto pk_dest = std::get_if<PubKeyDestination>(&address)) {
                    address = PKHash(pk_dest->GetPubKey());
                } else {
                    continue;
                }
            }
            result[address].emplace_back(coin);
        }
    }
    return result;
}

FilteredOutputGroups GroupOutputs(const CWallet& wallet,
                          const CoinsResult& coins,
                          const CoinSelectionParams& coin_sel_params,
                          const std::vector<SelectionFilter>& filters,
                          std::vector<OutputGroup>& ret_discarded_groups)
{
    FilteredOutputGroups filtered_groups;

    if (!coin_sel_params.m_avoid_partial_spends) {
        // Allowing partial spends means no grouping. Each COutput gets its own OutputGroup
        for (const auto& [type, outputs] : coins.coins) {
            for (const COutput& output : outputs) {
                // Get mempool info
                size_t ancestors, descendants;
                wallet.chain().getTransactionAncestry(output.outpoint.hash, ancestors, descendants);

                // Create a new group per output and add it to the all groups vector
                OutputGroup group(coin_sel_params);
                group.Insert(std::make_shared<COutput>(output), ancestors, descendants);

                // Each filter maps to a different set of groups
                bool accepted = false;
                for (const auto& sel_filter : filters) {
                    const auto& filter = sel_filter.filter;
                    if (!group.EligibleForSpending(filter)) continue;
                    filtered_groups[filter].Push(group, type, /*insert_positive=*/true, /*insert_mixed=*/true);
                    accepted = true;
                }
                if (!accepted) ret_discarded_groups.emplace_back(group);
            }
        }
        return filtered_groups;
    }

    // We want to combine COutputs that have the same scriptPubKey into single OutputGroups,
    // without creating a group whose inputs alone cannot fit in the transaction weight limit.
    // OUTPUT_GROUP_MAX_ENTRIES remains a hard privacy/fee bound for small inputs.
    // To do this, we maintain a map where the key is the scriptPubKey and the value is a vector of OutputGroups.
    // Inputs are ordered by descending weight and placed in the first same-script group with enough
    // residual capacity. If no group can accept the input within the weight or 100-entry cap, a new
    // OutputGroup is appended.
    typedef std::map<std::pair<CScript, OutputType>, std::vector<OutputGroup>> ScriptPubKeyToOutgroup;
    const auto& insert_output = [&](
            const std::shared_ptr<COutput>& output, OutputType type, size_t ancestors, size_t descendants,
            ScriptPubKeyToOutgroup& groups_map) {
        std::vector<OutputGroup>& groups = groups_map[std::make_pair(output->txout.scriptPubKey,type)];

        if (groups.size() == 0) {
            // No OutputGroups for this scriptPubKey yet, add one
            groups.emplace_back(coin_sel_params);
        }

        // First-fit packing lets a smaller input use residual capacity in an earlier group instead
        // of exposing that underfilled group as independently selectable. Inputs are processed in
        // descending weight order below, so every group skipped here is already unable to fit this
        // input or any previously processed (no-smaller) input.
        OutputGroup* group{nullptr};
        for (OutputGroup& candidate : groups) {
            if (!OutputGroupWouldOverflow(coin_sel_params, candidate.m_outputs.size(), candidate.m_weight, *output)) {
                group = &candidate;
                break;
            }
        }
        if (group == nullptr) {
            groups.emplace_back(coin_sel_params);
            group = &groups.back();
        }

        group->Insert(output, ancestors, descendants);
        if (output->input_bytes <= 0) {
            // OutputGroup::Insert intentionally cannot estimate an unknown input. APS grouping
            // has a conservative P2MR bound available, so retain it in the group's selection
            // weight without changing the COutput fee/effective-value bookkeeping.
            group->m_weight += GetMaximumStandardP2MRInputWeight();
        }
    };

    ScriptPubKeyToOutgroup spk_to_groups_map;
    ScriptPubKeyToOutgroup spk_to_positive_groups_map;
    for (const auto& [type, outs] : coins.coins) {
        std::vector<std::reference_wrapper<const COutput>> ordered_outputs;
        ordered_outputs.reserve(outs.size());
        for (const COutput& output : outs) ordered_outputs.emplace_back(std::cref(output));

        // AutomaticCoinSelection randomizes split candidates before grouping. Keep that randomized
        // order for equal-weight inputs, while stable weight ordering makes first-fit packing
        // capacity-aware for heterogeneous inputs sharing a destination.
        std::stable_sort(ordered_outputs.begin(), ordered_outputs.end(), [](const COutput& lhs, const COutput& rhs) {
            return EstimatedOutputInputWeight(lhs) > EstimatedOutputInputWeight(rhs);
        });

        for (const COutput& output : ordered_outputs) {
            size_t ancestors, descendants;
            wallet.chain().getTransactionAncestry(output.outpoint.hash, ancestors, descendants);

            const auto& shared_output = std::make_shared<COutput>(output);
            // Filter for positive only before adding the output
            if (output.GetEffectiveValue() > 0) {
                insert_output(shared_output, type, ancestors, descendants, spk_to_positive_groups_map);
            }

            // 'All' groups
            insert_output(shared_output, type, ancestors, descendants, spk_to_groups_map);
        }
    }

    // Now we go through the entire maps and pull out the OutputGroups
    const auto& push_output_groups = [&](const ScriptPubKeyToOutgroup& groups_map, bool positive_only) {
        for (const auto& [script, groups] : groups_map) {
            int64_t smallest_input_weight{std::numeric_limits<int64_t>::max()};
            for (const OutputGroup& candidate_group : groups) {
                for (const auto& output : candidate_group.m_outputs) {
                    smallest_input_weight = std::min(smallest_input_weight, EstimatedOutputInputWeight(*output));
                }
            }

            const auto group_is_full = [&](const OutputGroup& group) {
                if (group.m_outputs.size() >= OUTPUT_GROUP_MAX_ENTRIES) return true;
                if (smallest_input_weight == std::numeric_limits<int64_t>::max()) return false;
                return group.m_weight > MaxOutputGroupInputWeight(coin_sel_params) - smallest_input_weight;
            };

            // Preserve the historical reverse traversal, while evaluating fullness for every
            // weight-aware group rather than assuming only the final group can be partial.
            for (auto group_it = groups.rbegin(); group_it != groups.rend(); group_it++) {
                const OutputGroup& group = *group_it;

                // Each filter maps to a different set of groups
                bool accepted = false;
                for (const auto& sel_filter : filters) {
                    const auto& filter = sel_filter.filter;
                    if (!group.EligibleForSpending(filter)) continue;

                    // A lone group is the best possible all-at-once representation. With multiple
                    // groups, defer every group that could still accept the smallest input until a
                    // later filter explicitly permits partial groups.
                    if (groups.size() > 1 && !group_is_full(group) && !filter.m_include_partial_groups) {
                        continue;
                    }

                    OutputType type = script.second;
                    // Either insert the group into the positive-only groups or the mixed ones.
                    filtered_groups[filter].Push(group, type, positive_only, /*insert_mixed=*/!positive_only);
                    accepted = true;
                }
                // The positive-only groups are a subset of the mixed ones, don't record them twice
                if (!accepted && !positive_only) ret_discarded_groups.emplace_back(group);
            }
        }
    };

    push_output_groups(spk_to_groups_map, /*positive_only=*/ false);
    push_output_groups(spk_to_positive_groups_map, /*positive_only=*/ true);

    return filtered_groups;
}

FilteredOutputGroups GroupOutputs(const CWallet& wallet,
                                  const CoinsResult& coins,
                                  const CoinSelectionParams& params,
                                  const std::vector<SelectionFilter>& filters)
{
    std::vector<OutputGroup> unused;
    return GroupOutputs(wallet, coins, params, filters, unused);
}

// Returns true if the result contains an error and the message is not empty
static bool HasErrorMsg(const util::Result<SelectionResult>& res) { return !util::ErrorString(res).empty(); }

util::Result<SelectionResult> AttemptSelection(interfaces::Chain& chain, const CAmount& nTargetValue, OutputGroupTypeMap& groups,
                               const CoinSelectionParams& coin_selection_params, bool allow_mixed_output_types)
{
    // Run coin selection on each OutputType and compute the Waste Metric
    std::vector<SelectionResult> results;
    for (auto& [type, group] : groups.groups_by_type) {
        auto result{ChooseSelectionResult(chain, nTargetValue, group, coin_selection_params)};
        // If any specific error message appears here, then something particularly wrong happened.
        if (HasErrorMsg(result)) return result; // So let's return the specific error.
        // Append the favorable result.
        if (result) results.push_back(*result);
    }
    // If we have at least one solution for funding the transaction without mixing, choose the minimum one according to waste metric
    // and return the result
    if (results.size() > 0) return *std::min_element(results.begin(), results.end());

    // If we can't fund the transaction from any individual OutputType, run coin selection one last time
    // over all available coins, which would allow mixing.
    // If TypesCount() <= 1, there is nothing to mix.
    if (allow_mixed_output_types && groups.TypesCount() > 1) {
        return ChooseSelectionResult(chain, nTargetValue, groups.all_groups, coin_selection_params);
    }
    // Either mixing is not allowed and we couldn't find a solution from any single OutputType, or mixing was allowed and we still couldn't
    // find a solution using all available coins
    return util::Error();
};

util::Result<SelectionResult> ChooseSelectionResult(interfaces::Chain& chain, const CAmount& nTargetValue, Groups& groups, const CoinSelectionParams& coin_selection_params)
{
    // Vector of results. We will choose the best one based on waste.
    std::vector<SelectionResult> results;
    std::vector<util::Result<SelectionResult>> errors;
    auto append_error = [&] (util::Result<SelectionResult>&& result) {
        // If any specific error message appears here, then something different from a simple "no selection found" happened.
        // Let's save it, so it can be retrieved to the user if no other selection algorithm succeeded.
        if (HasErrorMsg(result)) {
            errors.emplace_back(std::move(result));
        }
    };

    // Maximum allowed weight for selected coins.
    int max_transaction_weight = coin_selection_params.m_max_tx_weight.value_or(MAX_STANDARD_TX_WEIGHT);
    int tx_weight_no_input = coin_selection_params.tx_noinputs_size * WITNESS_SCALE_FACTOR;
    int max_selection_weight = max_transaction_weight - tx_weight_no_input;
    if (max_selection_weight <= 0) {
        return util::Error{_("Maximum transaction weight is less than transaction weight without inputs")};
    }

    // SFFO frequently causes issues in the context of changeless input sets: skip BnB when SFFO is active
    if (!coin_selection_params.m_subtract_fee_outputs) {
        if (auto bnb_result{SelectCoinsBnB(groups.positive_group, nTargetValue, coin_selection_params.m_cost_of_change, max_selection_weight)}) {
            results.push_back(*bnb_result);
        } else append_error(std::move(bnb_result));
    }

    // Deduct change weight because remaining Coin Selection algorithms can create change output
    int change_outputs_weight = coin_selection_params.change_output_size * WITNESS_SCALE_FACTOR;
    max_selection_weight -= change_outputs_weight;
    if (max_selection_weight < 0 && results.empty()) {
        return util::Error{_("Maximum transaction weight is too low, can not accommodate change output")};
    }

    // The knapsack solver has some legacy behavior where it will spend dust outputs. We retain this behavior, so don't filter for positive only here.
    if (auto knapsack_result{KnapsackSolver(groups.mixed_group, nTargetValue, coin_selection_params.m_min_change_target, coin_selection_params.rng_fast, max_selection_weight)}) {
        results.push_back(*knapsack_result);
    } else append_error(std::move(knapsack_result));

    if (coin_selection_params.m_effective_feerate > CFeeRate{3 * coin_selection_params.m_long_term_feerate}) { // Minimize input set for feerates of at least 3×LTFRE (default: 30 ṩ/vB+)
        if (auto cg_result{CoinGrinder(groups.positive_group, nTargetValue, coin_selection_params.m_min_change_target, max_selection_weight)}) {
            cg_result->RecalculateWaste(coin_selection_params.min_viable_change, coin_selection_params.m_cost_of_change, coin_selection_params.m_change_fee);
            results.push_back(*cg_result);
        } else {
            append_error(std::move(cg_result));
        }
    }

    if (auto srd_result{SelectCoinsSRD(groups.positive_group, nTargetValue, coin_selection_params.m_change_fee, coin_selection_params.rng_fast, max_selection_weight)}) {
        results.push_back(*srd_result);
    } else append_error(std::move(srd_result));

    if (results.empty()) {
        // No solution found, retrieve the first explicit error (if any).
        // future: add 'severity level' to errors so the worst one can be retrieved instead of the first one.
        return errors.empty() ? util::Error() : std::move(errors.front());
    }

    // If the chosen input set has unconfirmed inputs, check for synergies from overlapping ancestry
    for (auto& result : results) {
        std::vector<COutPoint> outpoints;
        std::set<std::shared_ptr<COutput>> coins = result.GetInputSet();
        CAmount summed_bump_fees = 0;
        for (auto& coin : coins) {
            if (coin->depth > 0) continue; // Bump fees only exist for unconfirmed inputs
            outpoints.push_back(coin->outpoint);
            summed_bump_fees += coin->ancestor_bump_fees;
        }
        std::optional<CAmount> combined_bump_fee = chain.calculateCombinedBumpFee(outpoints, coin_selection_params.m_effective_feerate);
        if (!combined_bump_fee.has_value()) {
            return util::Error{_("Failed to calculate bump fees, because unconfirmed UTXOs depend on enormous cluster of unconfirmed transactions.")};
        }
        CAmount bump_fee_overestimate = summed_bump_fees - combined_bump_fee.value();
        // The mempool can change between the individual and combined bump-fee
        // snapshots. Never pass a negative discount to SelectionResult.
        if (bump_fee_overestimate > 0) {
            result.SetBumpFeeDiscount(bump_fee_overestimate);
        }
        result.RecalculateWaste(coin_selection_params.min_viable_change, coin_selection_params.m_cost_of_change, coin_selection_params.m_change_fee);
    }

    // Choose the result with the least waste
    // If the waste is the same, choose the one which spends more inputs.
    return *std::min_element(results.begin(), results.end());
}

util::Result<SelectionResult> SelectCoins(const CWallet& wallet, CoinsResult& available_coins, const PreSelectedInputs& pre_set_inputs,
                                          const CAmount& nTargetValue, const CCoinControl& coin_control,
                                          const CoinSelectionParams& coin_selection_params)
{
    // Deduct preset inputs amount from the search target
    CAmount selection_target = nTargetValue - pre_set_inputs.total_amount;

    // Return if automatic coin selection is disabled, and we don't cover the selection target
    if (!coin_control.m_allow_other_inputs && selection_target > 0) {
        return util::Error{_("The preselected coins total amount does not cover the transaction target. "
                             "Please allow other inputs to be automatically selected or include more coins manually")};
    }

    // Return if we can cover the target only with the preset inputs
    if (selection_target <= 0) {
        SelectionResult result(nTargetValue, SelectionAlgorithm::MANUAL);
        result.AddInputs(pre_set_inputs.coins, coin_selection_params.m_subtract_fee_outputs);
        result.RecalculateWaste(coin_selection_params.min_viable_change, coin_selection_params.m_cost_of_change, coin_selection_params.m_change_fee);
        return result;
    }

    // Return early only when the selectable pool cannot cover the target. A
    // negative-effective coin is omitted by the positive selection groups; it
    // must not reduce this upper bound and poison an otherwise sufficient
    // positive coin (notably a large P2MR UTXO beside small uneconomic ones).
    CAmount available_coins_total_amount{available_coins.GetTotalAmount()};
    if (!coin_selection_params.m_subtract_fee_outputs) {
        available_coins_total_amount = 0;
        for (const COutput& coin : available_coins.All()) {
            if (coin.HasEffectiveValue()) {
                available_coins_total_amount += std::max<CAmount>(coin.GetEffectiveValue(), 0);
            }
        }
    }
    if (selection_target > available_coins_total_amount) {
        return util::Error(); // Insufficient funds
    }

    // Start wallet Coin Selection procedure
    auto op_selection_result = AutomaticCoinSelection(wallet, available_coins, selection_target, coin_selection_params);
    if (!op_selection_result) return op_selection_result;

    // If needed, add preset inputs to the automatic coin selection result
    if (!pre_set_inputs.coins.empty()) {
        SelectionResult preselected(pre_set_inputs.total_amount, SelectionAlgorithm::MANUAL);
        preselected.AddInputs(pre_set_inputs.coins, coin_selection_params.m_subtract_fee_outputs);
        op_selection_result->Merge(preselected);
        op_selection_result->RecalculateWaste(coin_selection_params.min_viable_change,
                                                coin_selection_params.m_cost_of_change,
                                                coin_selection_params.m_change_fee);

        // Verify we haven't exceeded the maximum allowed weight
        int max_inputs_weight = coin_selection_params.m_max_tx_weight.value_or(MAX_STANDARD_TX_WEIGHT) - (coin_selection_params.tx_noinputs_size * WITNESS_SCALE_FACTOR);
        if (op_selection_result->GetWeight() > max_inputs_weight) {
            return util::Error{_("The combination of the pre-selected inputs and the wallet automatic inputs selection exceeds the transaction maximum weight. "
                                 "Please try sending a smaller amount or manually consolidating your wallet's UTXOs")};
        }
    }
    return op_selection_result;
}

util::Result<SelectionResult> AutomaticCoinSelection(const CWallet& wallet, CoinsResult& available_coins, const CAmount& value_to_select, const CoinSelectionParams& coin_selection_params)
{
    unsigned int limit_ancestor_count = 0;
    unsigned int limit_descendant_count = 0;
    wallet.chain().getPackageLimits(limit_ancestor_count, limit_descendant_count);
    const size_t max_ancestors = (size_t)std::max<int64_t>(1, limit_ancestor_count);
    const size_t max_descendants = (size_t)std::max<int64_t>(1, limit_descendant_count);
    const bool fRejectLongChains = gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS);

    // Splitting reused-address outputs into multiple groups can otherwise make their selection
    // order deterministic. Detect a hard-count or cumulative-weight split before grouping.
    bool requires_group_split{false};
    if (coin_selection_params.m_avoid_partial_spends) {
        std::map<std::pair<CScript, OutputType>, std::pair<size_t, int64_t>> prospective_groups;
        for (const auto& [type, outputs] : available_coins.coins) {
            for (const COutput& output : outputs) {
                auto& [entries, weight] = prospective_groups[std::make_pair(output.txout.scriptPubKey, type)];
                if (OutputGroupWouldOverflow(coin_selection_params, entries, weight, output)) {
                    requires_group_split = true;
                    break;
                }
                ++entries;
                weight += EstimatedOutputInputWeight(output);
            }
            if (requires_group_split) break;
        }
    }
    if (requires_group_split) {
        available_coins.Shuffle(coin_selection_params.rng_fast);
    }

    // Coin Selection attempts to select inputs from a pool of eligible UTXOs to fund the
    // transaction at a target feerate. If an attempt fails, more attempts may be made using a more
    // permissive CoinEligibilityFilter.
    {
        // Place coins eligibility filters on a scope increasing order.
        std::vector<SelectionFilter> ordered_filters{
                // If possible, fund the transaction with confirmed UTXOs only. Prefer at least six
                // confirmations on outputs received from other wallets and only spend confirmed change.
                {CoinEligibilityFilter(1, 6, 0), /*allow_mixed_output_types=*/false},
                {CoinEligibilityFilter(1, 1, 0)},
        };
        // Fall back to using zero confirmation change (but with as few ancestors in the mempool as
        // possible) if we cannot fund the transaction otherwise.
        if (wallet.m_spend_zero_conf_change) {
            ordered_filters.push_back({CoinEligibilityFilter(0, 1, 2)});
            ordered_filters.push_back({CoinEligibilityFilter(0, 1, std::min(size_t{4}, max_ancestors/3), std::min(size_t{4}, max_descendants/3))});
            ordered_filters.push_back({CoinEligibilityFilter(0, 1, max_ancestors/2, max_descendants/2)});
            // If partial groups are allowed, relax the requirement of spending OutputGroups (groups
            // of UTXOs sent to the same address, which are obviously controlled by a single wallet)
            // in their entirety.
            ordered_filters.push_back({CoinEligibilityFilter(0, 1, max_ancestors-1, max_descendants-1, /*include_partial=*/true)});
            // Try with unsafe inputs if they are allowed. This may spend unconfirmed outputs
            // received from other wallets.
            if (coin_selection_params.m_include_unsafe_inputs) {
                ordered_filters.push_back({CoinEligibilityFilter(/*conf_mine=*/0, /*conf_theirs*/0, max_ancestors-1, max_descendants-1, /*include_partial=*/true)});
            }
            // Try with unlimited ancestors/descendants. The transaction will still need to meet
            // mempool ancestor/descendant policy to be accepted to mempool and broadcasted, but
            // OutputGroups use heuristics that may overestimate ancestor/descendant counts.
            if (!fRejectLongChains) {
                ordered_filters.push_back({CoinEligibilityFilter(0, 1, std::numeric_limits<uint64_t>::max(),
                                                                   std::numeric_limits<uint64_t>::max(),
                                                                   /*include_partial=*/true)});
            }
        }

        // Group outputs and map them by coin eligibility filter
        std::vector<OutputGroup> discarded_groups;
        FilteredOutputGroups filtered_groups = GroupOutputs(wallet, available_coins, coin_selection_params, ordered_filters, discarded_groups);

        // Check if we still have enough balance after applying filters (some coins might be discarded)
        CAmount total_discarded = 0;
        CAmount total_unconf_long_chain = 0;
        for (const auto& group : discarded_groups) {
            total_discarded += group.GetSelectionAmount();
            if (group.m_ancestors >= max_ancestors || group.m_descendants >= max_descendants) total_unconf_long_chain += group.GetSelectionAmount();
        }

        if (CAmount total_amount = available_coins.GetTotalAmount() - total_discarded; total_amount < value_to_select) {
            // Special case, too-long-mempool cluster.
            if (total_amount + total_unconf_long_chain > value_to_select) {
                return util::Error{_("Unconfirmed UTXOs are available, but spending them creates a chain of transactions that will be rejected by the mempool")};
            }
            return util::Error{}; // General "Insufficient Funds"
        }

        // Walk-through the filters until the solution gets found.
        // If no solution is found, return the first detailed error (if any).
        // future: add "error level" so the worst one can be picked instead.
        std::vector<util::Result<SelectionResult>> res_detailed_errors;
        for (const auto& select_filter : ordered_filters) {
            auto it = filtered_groups.find(select_filter.filter);
            if (it == filtered_groups.end()) continue;
            if (auto res{AttemptSelection(wallet.chain(), value_to_select, it->second,
                                          coin_selection_params, select_filter.allow_mixed_output_types)}) {
                return res; // result found
            } else {
                // If any specific error message appears here, then something particularly wrong might have happened.
                // Save the error and continue the selection process. So if no solutions gets found, we can return
                // the detailed error to the upper layers.
                if (HasErrorMsg(res)) res_detailed_errors.emplace_back(std::move(res));
            }
        }

        // Return right away if we have a detailed error
        if (!res_detailed_errors.empty()) return std::move(res_detailed_errors.front());


        // General "Insufficient Funds"
        return util::Error{};
    }
}

static bool IsCurrentForAntiFeeSniping(interfaces::Chain& chain, const uint256& block_hash)
{
    if (chain.isInitialBlockDownload()) {
        return false;
    }
    constexpr int64_t MAX_ANTI_FEE_SNIPING_TIP_AGE = 8 * 60 * 60; // in seconds
    int64_t block_time;
    CHECK_NONFATAL(chain.findBlock(block_hash, FoundBlock().time(block_time)));
    if (block_time < (GetTime() - MAX_ANTI_FEE_SNIPING_TIP_AGE)) {
        return false;
    }
    return true;
}

/**
 * Set a height-based locktime for new transactions (uses the height of the
 * current chain tip unless we are not synced with the current chain
 */
static void DiscourageFeeSniping(CMutableTransaction& tx, FastRandomContext& rng_fast,
                                 interfaces::Chain& chain, const uint256& block_hash, int block_height)
{
    // All inputs must be added by now
    assert(!tx.vin.empty());
    // Discourage fee sniping.
    //
    // For a large miner the value of the transactions in the best block and
    // the mempool can exceed the cost of deliberately attempting to mine two
    // blocks to orphan the current best block. By setting nLockTime such that
    // only the next block can include the transaction, we discourage this
    // practice as the height restricted and limited blocksize gives miners
    // considering fee sniping fewer options for pulling off this attack.
    //
    // A simple way to think about this is from the wallet's point of view we
    // always want the blockchain to move forward. By setting nLockTime this
    // way we're basically making the statement that we only want this
    // transaction to appear in the next block; we don't want to potentially
    // encourage reorgs by allowing transactions to appear at lower heights
    // than the next block in forks of the best chain.
    //
    // Of course, the subsidy is high enough, and transaction volume low
    // enough, that fee sniping isn't a problem yet, but by implementing a fix
    // now we ensure code won't be written that makes assumptions about
    // nLockTime that preclude a fix later.
    if (IsCurrentForAntiFeeSniping(chain, block_hash)) {
        tx.nLockTime = block_height;

        // Secondly occasionally randomly pick a nLockTime even further back, so
        // that transactions that are delayed after signing for whatever reason,
        // e.g. high-latency mix networks and some CoinJoin implementations, have
        // better privacy.
        if (rng_fast.randrange(10) == 0) {
            tx.nLockTime = std::max(0, int(tx.nLockTime) - int(rng_fast.randrange(100)));
        }
    } else {
        // If our chain is lagging behind, we can't discourage fee sniping nor help
        // the privacy of high-latency transactions. To avoid leaking a potentially
        // unique "nLockTime fingerprint", set nLockTime to a constant.
        tx.nLockTime = 0;
    }
    // Sanity check all values
    assert(tx.nLockTime < LOCKTIME_THRESHOLD); // Type must be block height
    assert(tx.nLockTime <= uint64_t(block_height));
    for (const auto& in : tx.vin) {
        // Can not be FINAL for locktime to work
        assert(in.nSequence != CTxIn::SEQUENCE_FINAL);
        // May be MAX NONFINAL to disable both BIP68 and BIP125
        if (in.nSequence == CTxIn::MAX_SEQUENCE_NONFINAL) continue;
        // May be MAX BIP125 to disable BIP68 and enable BIP125
        if (in.nSequence == MAX_BIP125_RBF_SEQUENCE) continue;
        // The wallet does not support any other sequence-use right now.
        assert(false);
    }
}

void MaybeDiscourageFeeSniping2(const CWallet &wallet,
                               CMutableTransaction& tx)
{
    AssertLockHeld(wallet.cs_wallet);

    for (const CTxIn& tx_in : tx.vin) {
        // Checks sequence values consistent with DiscourageFeeSniping
        if (tx_in.nSequence != CTxIn::MAX_SEQUENCE_NONFINAL && tx_in.nSequence != MAX_BIP125_RBF_SEQUENCE) {
            // If an input has an incompatible sequence, we can't do anti-fee-sniping
            return;
        }
    }

    FastRandomContext rng_fast;
    DiscourageFeeSniping(tx, rng_fast, wallet.chain(), wallet.GetLastBlockHash(), wallet.GetLastBlockHeight());
}

size_t GetSerializeSizeForRecipient(const CRecipient& recipient)
{
    return ::GetSerializeSize(CTxOut(recipient.nAmount, GetScriptForDestination(recipient.dest)));
}

bool IsDust(const CRecipient& recipient, const CFeeRate& dustRelayFee)
{
    return ::IsDust(CTxOut(recipient.nAmount, GetScriptForDestination(recipient.dest)), dustRelayFee);
}

static util::Result<CreatedTransactionResult> CreateTransactionInternal(
        CWallet& wallet,
        const std::vector<CRecipient>& vecSend,
        std::optional<unsigned int> change_pos,
        const CCoinControl& coin_control,
        bool sign,
        bool* inputs_failed) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    FastRandomContext rng_fast;
    CMutableTransaction txNew; // The resulting transaction that we make

    if (coin_control.m_version) {
        txNew.version = coin_control.m_version.value();
    }

    CoinSelectionParams coin_selection_params{rng_fast}; // Parameters for coin selection, init with dummy
    coin_selection_params.m_avoid_partial_spends = coin_control.m_avoid_partial_spends;
    coin_selection_params.m_include_unsafe_inputs = coin_control.m_include_unsafe_inputs;
    coin_selection_params.m_max_tx_weight = coin_control.m_max_tx_weight.value_or(MAX_STANDARD_TX_WEIGHT);
    int minimum_tx_weight = MIN_STANDARD_TX_NONWITNESS_SIZE * WITNESS_SCALE_FACTOR;
    if (coin_selection_params.m_max_tx_weight.value() < minimum_tx_weight || coin_selection_params.m_max_tx_weight.value() > MAX_STANDARD_TX_WEIGHT) {
        return util::Error{strprintf(_("Maximum transaction weight must be between %d and %d"), minimum_tx_weight, MAX_STANDARD_TX_WEIGHT)};
    }
    // Set the long term feerate estimate to the wallet's consolidate feerate
    coin_selection_params.m_long_term_feerate = wallet.m_consolidate_feerate;
    // Static vsize overhead + outputs vsize. 4 nVersion, 4 nLocktime, 1 input count, 1 witness overhead (dummy, flag, stack size)
    coin_selection_params.tx_noinputs_size = 10 + GetSizeOfCompactSize(vecSend.size()); // bytes for output count

    CAmount recipients_sum = 0;
    const OutputType change_type = wallet.TransactionChangeType(coin_control.m_change_type ? *coin_control.m_change_type : wallet.m_default_change_type, vecSend);
    ReserveDestination reservedest(&wallet, change_type);
    unsigned int outputs_to_subtract_fee_from = 0; // The number of outputs which we are subtracting the fee from
    for (const auto& recipient : vecSend) {
        if (IsDust(recipient, wallet.chain().relayDustFee())) {
            return util::Error{_("Transaction amount too small")};
        }

        // Include the fee cost for outputs.
        coin_selection_params.tx_noinputs_size += GetSerializeSizeForRecipient(recipient);
        recipients_sum += recipient.nAmount;

        if (recipient.fSubtractFeeFromAmount) {
            outputs_to_subtract_fee_from++;
            coin_selection_params.m_subtract_fee_outputs = true;
        }
    }

    // Create change script that will be used if we need change
    CScript scriptChange;
    bilingual_str error; // possible error str

    // coin control: send change to custom address
    if (!std::get_if<CNoDestination>(&coin_control.destChange)) {
        scriptChange = GetScriptForDestination(coin_control.destChange);
    } else { // no coin control: send change to newly generated address
        // Note: We use a new key here to keep it from being obvious which side is the change.
        //  The drawback is that by not reusing a previous key, the change may be lost if a
        //  backup is restored, if the backup doesn't have the new private key for the change.
        //  If we reused the old key, it would be possible to add code to look for and
        //  rediscover unknown transactions that were written with keys of ours to recover
        //  post-backup change.

        // Reserve a new key pair from key pool. If it fails, provide a dummy
        // destination in case we don't need change.
        CTxDestination dest;
        auto op_dest = reservedest.GetReservedDestination(true);
        if (!op_dest) {
            error = _("Transaction needs a change address, but we can't generate it.") + Untranslated(" ") + util::ErrorString(op_dest);
        } else {
            dest = *op_dest;
            scriptChange = GetScriptForDestination(dest);
        }
        // A valid destination implies a change script (and
        // vice-versa). An empty change script will abort later, if the
        // change keypool ran out, but change is required.
        CHECK_NONFATAL(IsValidDestination(dest) != scriptChange.empty());
    }
    CTxOut change_prototype_txout(0, scriptChange);
    coin_selection_params.change_output_size = GetSerializeSize(change_prototype_txout);

    // Get size of spending the change output
    int change_spend_size = CalculateMaximumSignedInputSize(change_prototype_txout, &wallet, /*coin_control=*/nullptr);
    // If the wallet doesn't know how to sign change output, assume p2sh-p2wpkh
    // as lower-bound to allow BnB to do it's thing
    if (change_spend_size == -1) {
        coin_selection_params.change_spend_size = DUMMY_NESTED_P2WPKH_INPUT_SIZE;
    } else {
        coin_selection_params.change_spend_size = change_spend_size;
    }

    // Set discard feerate
    coin_selection_params.m_discard_feerate = GetDiscardRate(wallet);

    // Get the fee rate to use effective values in coin selection
    FeeCalculation feeCalc;
    coin_selection_params.m_effective_feerate = GetMinimumFeeRate(wallet, coin_control, &feeCalc);
    // Do not, ever, assume that it's fine to change the fee rate if the user has explicitly
    // provided one
    if (coin_control.m_feerate && coin_selection_params.m_effective_feerate > *coin_control.m_feerate) {
        return util::Error{strprintf(_("Fee rate (%s) is lower than the minimum fee rate setting (%s)"), coin_control.m_feerate->ToString(FeeEstimateMode::SAT_VB), coin_selection_params.m_effective_feerate.ToString(FeeEstimateMode::SAT_VB))};
    }
    if (feeCalc.reason == FeeReason::FALLBACK && !wallet.m_allow_fallback_fee) {
        // eventually allow a fallback fee
        return util::Error{strprintf(_("Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable %s."), "-fallbackfee")};
    }

    // Calculate the cost of change
    // Cost of change is the cost of creating the change output + cost of spending the change output in the future.
    // For creating the change output now, we use the effective feerate.
    // For spending the change output in the future, we use the discard feerate for now.
    // So cost of change = (change output size * effective feerate) + (size of spending change output * discard feerate)
    coin_selection_params.m_change_fee = coin_selection_params.m_effective_feerate.GetFee(coin_selection_params.change_output_size);
    coin_selection_params.m_cost_of_change = coin_selection_params.m_discard_feerate.GetFee(coin_selection_params.change_spend_size) + coin_selection_params.m_change_fee;

    coin_selection_params.m_min_change_target = GenerateChangeTarget(std::floor(recipients_sum / vecSend.size()), coin_selection_params.m_change_fee, rng_fast);

    // The smallest change amount should be:
    // 1. at least equal to dust threshold
    // 2. at least 1 sat greater than fees to spend it at m_discard_feerate
    const auto dust = GetDustThreshold(change_prototype_txout, coin_selection_params.m_discard_feerate);
    const auto change_spend_fee = coin_selection_params.m_discard_feerate.GetFee(coin_selection_params.change_spend_size);
    coin_selection_params.min_viable_change = std::max(change_spend_fee + 1, dust);

    // Include the fees for things that aren't inputs, excluding the change output
    const CAmount not_input_fees = coin_selection_params.m_effective_feerate.GetFee(coin_selection_params.m_subtract_fee_outputs ? 0 : coin_selection_params.tx_noinputs_size);
    CAmount selection_target = recipients_sum + not_input_fees;

    // This can only happen if feerate is 0, and requested destinations are value of 0 (e.g. OP_RETURN)
    // and no pre-selected inputs. This will result in 0-input transaction, which is consensus-invalid anyways
    if (selection_target == 0 && !coin_control.HasSelected()) {
        return util::Error{_("Transaction requires one destination of non-0 value, a non-0 feerate, or a pre-selected input")};
    }

    // Fetch manually selected coins
    PreSelectedInputs preset_inputs;
    if (coin_control.HasSelected()) {
        auto res_fetch_inputs = FetchSelectedInputs(wallet, coin_control, coin_selection_params);
        if (!res_fetch_inputs) {
            if (inputs_failed) *inputs_failed = true;
            return util::Error{util::ErrorString(res_fetch_inputs)};
        }
        preset_inputs = *res_fetch_inputs;
    }

    // Fetch wallet available coins if "other inputs" are
    // allowed (coins automatically selected by the wallet)
    CoinsResult available_coins;
    if (coin_control.m_allow_other_inputs) {
        auto res_available_coins = AvailableCoins(wallet, &coin_control, coin_selection_params.m_effective_feerate);
        if (!res_available_coins) return util::Error{util::ErrorString(res_available_coins)};
        available_coins = *res_available_coins;
    }

    // Choose coins to use
    auto select_coins_res = SelectCoins(wallet, available_coins, preset_inputs, /*nTargetValue=*/selection_target, coin_control, coin_selection_params);
    if (!select_coins_res) {
        // 'SelectCoins' either returns a specific error message or, if empty, means a general "Insufficient funds".
        const bilingual_str& err = util::ErrorString(select_coins_res);
        if (inputs_failed) *inputs_failed = true;
        return util::Error{err.empty() ?_("Insufficient funds") : err};
    }
    const SelectionResult& result = *select_coins_res;
    TRACEPOINT(coin_selection, selected_coins,
           wallet.GetName().c_str(),
           GetAlgorithmName(result.GetAlgo()).c_str(),
           result.GetTarget(),
           result.GetWaste(),
           result.GetSelectedValue());

    // vouts to the payees
    txNew.vout.reserve(vecSend.size() + 1); // + 1 because of possible later insert
    for (const auto& recipient : vecSend)
    {
        txNew.vout.emplace_back(recipient.nAmount, GetScriptForDestination(recipient.dest));
    }
    const CAmount change_amount = result.GetChange(coin_selection_params.min_viable_change, coin_selection_params.m_change_fee);
    if (change_amount > 0) {
        CTxOut newTxOut(change_amount, scriptChange);
        if (!change_pos) {
            // Insert change txn at random position:
            change_pos = rng_fast.randrange(txNew.vout.size() + 1);
        } else if ((unsigned int)*change_pos > txNew.vout.size()) {
            return util::Error{_("Transaction change output index out of range")};
        }
        txNew.vout.insert(txNew.vout.begin() + *change_pos, newTxOut);
    } else {
        change_pos = std::nullopt;
    }

    // Shuffle selected coins and fill in final vin
    std::vector<std::shared_ptr<COutput>> selected_coins = result.GetShuffledInputVector();

    if (coin_control.HasSelected() && coin_control.HasSelectedOrder()) {
        // When there are preselected inputs, we need to move them to be the first UTXOs
        // and have them be in the order selected. We can use stable_sort for this, where we
        // compare with the positions stored in coin_control. The COutputs that have positions
        // will be placed before those that don't, and those positions will be in order.
        std::stable_sort(selected_coins.begin(), selected_coins.end(),
            [&coin_control](const std::shared_ptr<COutput>& a, const std::shared_ptr<COutput>& b) {
                auto a_pos = coin_control.GetSelectionPos(a->outpoint);
                auto b_pos = coin_control.GetSelectionPos(b->outpoint);
                if (a_pos.has_value() && b_pos.has_value()) {
                    return a_pos.value() < b_pos.value();
                } else if (a_pos.has_value() && !b_pos.has_value()) {
                    return true;
                } else {
                    return false;
                }
            });
    }

    // The sequence number is set to non-maxint so that DiscourageFeeSniping
    // works.
    //
    // BIP125 defines opt-in RBF as any nSequence < maxint-1, so
    // we use the highest possible value in that range (maxint-2)
    // to avoid conflicting with other possible uses of nSequence,
    // and in the spirit of "smallest possible change from prior
    // behavior."
    bool use_anti_fee_sniping = true;
    const uint32_t default_sequence{coin_control.m_signal_bip125_rbf.value_or(wallet.m_signal_rbf) ? MAX_BIP125_RBF_SEQUENCE : CTxIn::MAX_SEQUENCE_NONFINAL};
    txNew.vin.reserve(selected_coins.size());
    for (const auto& coin : selected_coins) {
        std::optional<uint32_t> sequence = coin_control.GetSequence(coin->outpoint);
        if (sequence) {
            // If an input has a preset sequence, we can't do anti-fee-sniping
            use_anti_fee_sniping = false;
        }
        txNew.vin.emplace_back(coin->outpoint, CScript{}, sequence.value_or(default_sequence));

        auto scripts = coin_control.GetScripts(coin->outpoint);
        if (scripts.first) {
            txNew.vin.back().scriptSig = *scripts.first;
        }
        if (scripts.second) {
            txNew.vin.back().scriptWitness = *scripts.second;
        }
    }
    if (coin_control.m_locktime) {
        txNew.nLockTime = coin_control.m_locktime.value();
        // If we have a locktime set, we can't use anti-fee-sniping
        use_anti_fee_sniping = false;
    }
    if (use_anti_fee_sniping) {
        DiscourageFeeSniping(txNew, rng_fast, wallet.chain(), wallet.GetLastBlockHash(), wallet.GetLastBlockHeight());
    }

    // Calculate the transaction fee
    TxSize tx_sizes = CalculateMaximumSignedTxSize(CTransaction(txNew), &wallet, &coin_control);
    int nBytes = tx_sizes.vsize;
    if (nBytes == -1) {
        if (inputs_failed) *inputs_failed = true;
        return util::Error{_("Missing solving data for estimating transaction size")};
    }
    CAmount fee_needed = coin_selection_params.m_effective_feerate.GetFee(nBytes) + result.GetTotalBumpFees();
    const CAmount output_value = CalculateOutputValue(txNew);
    Assume(recipients_sum + change_amount == output_value);
    CAmount current_fee = result.GetSelectedValue() - output_value;

    // Sanity check that the fee cannot be negative as that means we have more output value than input value
    if (current_fee < 0) {
        return util::Error{Untranslated(STR_INTERNAL_BUG("Fee paid < 0"))};
    }

    // If there is a change output and we overpay the fees then increase the change to match the fee needed
    if (change_pos && fee_needed < current_fee) {
        auto& change = txNew.vout.at(*change_pos);
        change.nValue += current_fee - fee_needed;
        current_fee = result.GetSelectedValue() - CalculateOutputValue(txNew);
        if (fee_needed != current_fee) {
            return util::Error{Untranslated(STR_INTERNAL_BUG("Change adjustment: Fee needed != fee paid"))};
        }
    }

    // Reduce output values for subtractFeeFromAmount
    if (coin_selection_params.m_subtract_fee_outputs) {
        CAmount to_reduce = fee_needed - current_fee;
        unsigned int i = 0;
        bool fFirst = true;
        for (const auto& recipient : vecSend)
        {
            if (change_pos && i == *change_pos) {
                ++i;
            }
            CTxOut& txout = txNew.vout[i];

            if (recipient.fSubtractFeeFromAmount)
            {
                txout.nValue -= to_reduce / outputs_to_subtract_fee_from; // Subtract fee equally from each selected recipient

                if (fFirst) // first receiver pays the remainder not divisible by output count
                {
                    fFirst = false;
                    txout.nValue -= to_reduce % outputs_to_subtract_fee_from;
                }

                // Error if this output is reduced to be below dust
                if (IsDust(txout, wallet.chain().relayDustFee())) {
                    if (txout.nValue < 0) {
                        return util::Error{_("The transaction amount is too small to pay the fee")};
                    } else {
                        return util::Error{_("The transaction amount is too small to send after the fee has been deducted")};
                    }
                }
            }
            ++i;
        }
        current_fee = result.GetSelectedValue() - CalculateOutputValue(txNew);
        if (fee_needed != current_fee) {
            return util::Error{Untranslated(STR_INTERNAL_BUG("SFFO: Fee needed != fee paid"))};
        }
    }

    if (fee_needed > current_fee && change_pos) {
        const CAmount fee_shortfall = fee_needed - current_fee;
        CTxOut& change = txNew.vout.at(*change_pos);
        const CAmount remaining_change = change.nValue - fee_shortfall;

        // Coin selection can leave a small fee shortfall once the full signed
        // transaction size is known. Prefer shrinking or dropping change over
        // aborting the transaction after input selection has already succeeded.
        if (remaining_change >= coin_selection_params.min_viable_change) {
            change.nValue = remaining_change;
        } else {
            txNew.vout.erase(txNew.vout.begin() + *change_pos);
            change_pos = std::nullopt;
        }

        tx_sizes = CalculateMaximumSignedTxSize(CTransaction(txNew), &wallet, &coin_control);
        nBytes = tx_sizes.vsize;
        if (nBytes == -1) {
            if (inputs_failed) *inputs_failed = true;
            return util::Error{_("Missing solving data for estimating transaction size")};
        }
        fee_needed = coin_selection_params.m_effective_feerate.GetFee(nBytes) + result.GetTotalBumpFees();
        current_fee = result.GetSelectedValue() - CalculateOutputValue(txNew);
    }

    // fee_needed should now always be less than or equal to the current fees that we pay.
    // If it is not, it is a bug.
    if (fee_needed > current_fee) {
        return util::Error{Untranslated(STR_INTERNAL_BUG("Fee needed > fee paid"))};
    }

    // Give up if change keypool ran out and change is required
    if (scriptChange.empty() && change_pos) {
        return util::Error{error};
    }

    // The mempool refuses a transaction over MAX_STANDARD_TX_SIGOPS_COST. An
    // SLH-DSA CHECKSIGADD alone costs 5,000, so P2MR multisig inputs reach it
    // far below the weight limit. Signing does not change the count, so check
    // it before signing.
    if (tx_sizes.sigop_cost > MAX_STANDARD_TX_SIGOPS_COST) {
        return util::Error{_("Transaction has too many signature operations to relay. Please spend fewer inputs at a time")};
    }

    if (sign && !wallet.SignTransaction(txNew, coin_control.m_preferred_pq_signing_algo)) {
        return util::Error{_("Signing transaction failed")};
    }

    // Return the constructed transaction data.
    CTransactionRef tx = MakeTransactionRef(std::move(txNew));

    // Limit size
    if ((sign && GetTransactionWeight(*tx) > MAX_STANDARD_TX_WEIGHT) ||
        (!sign && tx_sizes.weight > MAX_STANDARD_TX_WEIGHT))
    {
        return util::Error{_("Transaction too large")};
    }

    if (current_fee > wallet.m_default_max_tx_fee) {
        return util::Error{TransactionErrorString(TransactionError::MAX_FEE_EXCEEDED)};
    }

    if (gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS)) {
        // Lastly, ensure this tx will pass the mempool's chain limits
        auto result = wallet.chain().checkChainLimits(tx);
        if (!result) {
            return util::Error{util::ErrorString(result)};
        }
    }

    // Before we return success, we assume any change key will be used to prevent
    // accidental reuse.
    reservedest.KeepDestination();

    wallet.WalletLogPrintf("Coin Selection: Algorithm:%s, Waste Metric Score:%d\n", GetAlgorithmName(result.GetAlgo()), result.GetWaste());
    wallet.WalletLogPrintf("Fee Calculation: Fee:%d Bytes:%u Tgt:%d (requested %d) Reason:\"%s\" Decay %.5f: Estimation: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out) Fail: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out)\n",
              current_fee, nBytes, feeCalc.returnedTarget, feeCalc.desiredTarget, StringForFeeReason(feeCalc.reason), feeCalc.est.decay,
              feeCalc.est.pass.start, feeCalc.est.pass.end,
              (feeCalc.est.pass.totalConfirmed + feeCalc.est.pass.inMempool + feeCalc.est.pass.leftMempool) > 0.0 ? 100 * feeCalc.est.pass.withinTarget / (feeCalc.est.pass.totalConfirmed + feeCalc.est.pass.inMempool + feeCalc.est.pass.leftMempool) : 0.0,
              feeCalc.est.pass.withinTarget, feeCalc.est.pass.totalConfirmed, feeCalc.est.pass.inMempool, feeCalc.est.pass.leftMempool,
              feeCalc.est.fail.start, feeCalc.est.fail.end,
              (feeCalc.est.fail.totalConfirmed + feeCalc.est.fail.inMempool + feeCalc.est.fail.leftMempool) > 0.0 ? 100 * feeCalc.est.fail.withinTarget / (feeCalc.est.fail.totalConfirmed + feeCalc.est.fail.inMempool + feeCalc.est.fail.leftMempool) : 0.0,
              feeCalc.est.fail.withinTarget, feeCalc.est.fail.totalConfirmed, feeCalc.est.fail.inMempool, feeCalc.est.fail.leftMempool);
    return CreatedTransactionResult(tx, current_fee, change_pos, feeCalc);
}

util::Result<CreatedTransactionResult> CreateTransaction(
        CWallet& wallet,
        const std::vector<CRecipient>& vecSend,
        std::optional<unsigned int> change_pos,
        const CCoinControl& coin_control_in,
        bool sign,
        bool* inputs_failed)
{
    AssertLockHeld(wallet.cs_wallet);

    // Inside the ML-DSA disable window CWallet::SignTransaction signs the
    // SLH-DSA leaf. Size and fund the transaction for that leaf too, so the
    // fee covers its larger witness and sigop cost.
    CCoinControl coin_control{coin_control_in};
    coin_control.m_preferred_pq_signing_algo = wallet.PQSigningAlgoForNextBlock(coin_control.m_preferred_pq_signing_algo);

    if (vecSend.empty()) {
        return util::Error{_("Transaction must have at least one recipient")};
    }

    if (std::any_of(vecSend.cbegin(), vecSend.cend(), [](const auto& recipient){ return recipient.nAmount < 0; })) {
        return util::Error{_("Transaction amounts must not be negative")};
    }

    // CreateTransactionInternal adds the amounts into recipients_sum and the
    // coin selection works with that sum. The values of a raw transaction
    // (fundrawtransaction) are not range checked, and many outputs that are
    // each in range (createexchangebatch) can still add up past MAX_MONEY or
    // past the range of CAmount. The amounts are not negative here, so a sum
    // within MoneyRange after each output also keeps each amount in range.
    CAmount recipients_sum{0};
    for (const auto& recipient : vecSend) {
        const auto sum{CheckedAdd(recipients_sum, recipient.nAmount)};
        if (!sum || !MoneyRange(*sum)) {
            return util::Error{_("Transaction amounts out of range")};
        }
        recipients_sum = *sum;
    }

    // The grouped comparison is discarded unless its fee is within
    // -maxapsfee. Build both unsigned and sign only the one that is kept.
    // Signing both spends a full PQ signature round on a transaction that
    // is then thrown away.
    const bool defer_sign = sign && wallet.m_max_aps_fee > -1 && !coin_control.m_avoid_partial_spends;
    auto res = CreateTransactionInternal(wallet, vecSend, change_pos, coin_control, sign && !defer_sign, inputs_failed);
    TRACEPOINT(coin_selection, normal_create_tx_internal,
           wallet.GetName().c_str(),
           bool(res),
           res ? res->fee : 0,
           res && res->change_pos.has_value() ? int32_t(*res->change_pos) : -1);
    if (!res) return res;
    const auto sign_result = [&](const CreatedTransactionResult& chosen) -> util::Result<CreatedTransactionResult> {
        CMutableTransaction mtx{*chosen.tx};
        if (!wallet.SignTransaction(mtx, coin_control.m_preferred_pq_signing_algo)) {
            return util::Error{_("Signing transaction failed")};
        }
        if (GetTransactionWeight(CTransaction{mtx}) > MAX_STANDARD_TX_WEIGHT) {
            return util::Error{_("Transaction too large")};
        }
        CTransactionRef tx = MakeTransactionRef(std::move(mtx));
        // The internal build checked the chain limits on the unsigned
        // transaction. Check them again with the signed vsize.
        if (gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS)) {
            auto result = wallet.chain().checkChainLimits(tx);
            if (!result) {
                return util::Error{util::ErrorString(result)};
            }
        }
        return CreatedTransactionResult(tx, chosen.fee, chosen.change_pos, chosen.fee_calc);
    };
    const auto& txr_ungrouped = *res;
    // try with avoidpartialspends unless it's enabled already
    if (txr_ungrouped.fee > 0 /* 0 means non-functional fee rate estimation */ && wallet.m_max_aps_fee > -1 && !coin_control.m_avoid_partial_spends) {
        TRACEPOINT(coin_selection, attempting_aps_create_tx, wallet.GetName().c_str());
        CCoinControl tmp_cc = coin_control;
        tmp_cc.m_avoid_partial_spends = true;

        // Reuse the change destination from the first creation attempt to avoid skipping BIP44 indexes
        if (txr_ungrouped.change_pos) {
            ExtractDestination(txr_ungrouped.tx->vout[*txr_ungrouped.change_pos].scriptPubKey, tmp_cc.destChange);
        }

        auto txr_grouped = CreateTransactionInternal(wallet, vecSend, change_pos, tmp_cc, /*sign=*/false, /*inputs_failed=*/nullptr);
        // if fee of this alternative one is within the range of the max fee, we use this one
        const bool use_aps{txr_grouped.has_value() ? (txr_grouped->fee <= txr_ungrouped.fee + wallet.m_max_aps_fee) : false};
        TRACEPOINT(coin_selection, aps_create_tx_internal,
               wallet.GetName().c_str(),
               use_aps,
               txr_grouped.has_value(),
               txr_grouped.has_value() ? txr_grouped->fee : 0,
               txr_grouped.has_value() && txr_grouped->change_pos.has_value() ? int32_t(*txr_grouped->change_pos) : -1);
        if (txr_grouped) {
            wallet.WalletLogPrintf("Fee non-grouped = %lld, grouped = %lld, using %s\n",
                txr_ungrouped.fee, txr_grouped->fee, use_aps ? "grouped" : "non-grouped");
        }
        if (defer_sign) {
            return sign_result(use_aps && txr_grouped ? *txr_grouped : txr_ungrouped);
        }
        if (use_aps && txr_grouped) return txr_grouped;
    }
    if (defer_sign) return sign_result(txr_ungrouped);
    return res;
}

util::Result<CreatedTransactionResult> FundTransaction(CWallet& wallet, const CMutableTransaction& tx, const std::vector<CRecipient>& vecSend, std::optional<unsigned int> change_pos, bool lockUnspents, CCoinControl coinControl, bool* inputs_failed)
{
    // We want to make sure tx.vout is not used now that we are passing outputs as a vector of recipients.
    // This sets us up to remove tx completely in a future PR in favor of passing the inputs directly.
    assert(tx.vout.empty());

    // Set the user desired locktime
    coinControl.m_locktime = tx.nLockTime;

    // Set the user desired version
    coinControl.m_version = tx.version;

    // The caller must hold cs_wallet to prevent races to the new locked unspents between the
    // CreateTransaction call and LockCoin calls (when lockUnspents is true).
    AssertLockHeld(wallet.cs_wallet);

    // Fetch specified UTXOs from the UTXO set to get the scriptPubKeys and values of the outputs being selected
    // and to match with the given solving_data. Only used for non-wallet outputs.
    std::map<COutPoint, Coin> coins;
    for (const CTxIn& txin : tx.vin) {
        coins[txin.prevout]; // Create empty map entry keyed by prevout.
    }
    wallet.chain().findCoins(coins);

    for (const CTxIn& txin : tx.vin) {
        const auto& outPoint = txin.prevout;
        PreselectedInput& preset_txin = coinControl.Select(outPoint);
        if (!wallet.IsMine(outPoint)) {
            if (coins[outPoint].out.IsNull()) {
                return util::Error{_("Unable to find UTXO for external input")};
            }

            // The input was not in the wallet, but is in the UTXO set, so select as external
            preset_txin.SetTxOut(coins[outPoint].out);
        }
        preset_txin.SetSequence(txin.nSequence);
        preset_txin.SetScriptSig(txin.scriptSig);
        preset_txin.SetScriptWitness(txin.scriptWitness);
    }

    auto res = CreateTransaction(wallet, vecSend, change_pos, coinControl, false, inputs_failed);
    if (!res) {
        return res;
    }

    if (lockUnspents) {
        for (const CTxIn& txin : res->tx->vin) {
            wallet.LockCoin(txin.prevout);
        }
    }

    return res;
}
} // namespace wallet
