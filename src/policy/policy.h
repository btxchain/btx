// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_POLICY_H
#define BITCOIN_POLICY_POLICY_H

#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/solver.h>

#include <cstdint>
#include <string>
#include <unordered_set>
#include <utility>

class CCoinsViewCache;
class CFeeRate;
class CScript;
namespace kernel {
struct MemPoolOptions;
};

/** Default for -blockmaxsize, which controls the maximum size of block the mining code will create **/
static const unsigned int DEFAULT_BLOCK_MAX_SIZE = 24000000;
/** Default for -blockprioritysize, maximum space for zero/low-fee transactions.
 * Priority mining scans the full mempool before fee/package selection, so keep
 * it opt-in during the v0.32.9 emergency template-performance profile. **/
static const unsigned int DEFAULT_BLOCK_PRIORITY_SIZE = 0;
/** Minimum priority for transactions to be accepted into the priority area **/
static const double MINIMUM_TX_PRIORITY = COIN * 144 / 250;
/** Default for -blockmaxweight, which controls the range of block weights the mining code will create.
 * Raised to use the full consensus-allowed weight (24 MWU) for maximum throughput. **/
static constexpr unsigned int DEFAULT_BLOCK_MAX_WEIGHT{MAX_BLOCK_WEIGHT};
/** Default transaction-count cap for block templates created by mining code.
 * BTX transactions can be CPU-expensive to validate; bounding template work
 * gives miners a fast non-empty alternative to coinbase-only templates during
 * mempool pressure. Set -blockmaxtemplatetxs=0 to restore unlimited selection. */
static constexpr unsigned int DEFAULT_BLOCK_MAX_TEMPLATE_TXS{25};
/** Default for BlockCreateOptions.block_reserved_size **/
static constexpr unsigned int DEFAULT_BLOCK_RESERVED_SIZE{1000};
/** Default for -blockreservedweight **/
static constexpr unsigned int DEFAULT_BLOCK_RESERVED_WEIGHT{8000};
/** This accounts for the block header, var_int encoding of the transaction count and a minimally viable
 * coinbase transaction. It adds an additional safety margin, because even with a thorough understanding
 * of block serialization, it's easy to make a costly mistake when trying to squeeze every last byte.
 * Setting a lower value is prevented at startup. */
static constexpr unsigned int MINIMUM_BLOCK_RESERVED_WEIGHT{2000};
/** Default for -blockmintxfee, which sets the minimum feerate for a transaction in blocks created by mining code **/
static constexpr unsigned int DEFAULT_BLOCK_MIN_TX_FEE{1000};
/** The maximum weight for transactions we're willing to relay/mine */
static constexpr int32_t MAX_STANDARD_TX_WEIGHT{1200000};
/** Shielded policy weight is normalized against the 24 MWU block budget across
 * serialized bytes, verify units, scan units, and tree updates. Give
 * shielded families a dedicated standardness ceiling so wallet-sized
 * `shielded_v2` transactions can relay without inheriting the tighter legacy
 * transparent cap. */
static constexpr int32_t MAX_STANDARD_SHIELDED_POLICY_WEIGHT{2400000};
/** `v2_ingress_batch` scales with both consumed notes and reserve outputs, so
 * keep a dedicated ingress ceiling that covers validated multishard ingress
 * batches without widening the rest of the shielded families to the same
 * limit. */
static constexpr int32_t MAX_STANDARD_INGRESS_SHIELDED_POLICY_WEIGHT{11000000};
/** The minimum non-witness size for transactions we're willing to relay/mine: one larger than 64  */
static constexpr unsigned int MIN_STANDARD_TX_NONWITNESS_SIZE{65};
/** Maximum number of signature check operations in an IsStandard() P2SH script */
static constexpr unsigned int MAX_P2SH_SIGOPS{15};
/** The maximum number of sigops we're willing to relay/mine in a single tx.
 * Raised from /5 to /3 to allow more PQ multisig inputs per transaction. */
static constexpr unsigned int MAX_STANDARD_TX_SIGOPS_COST{MAX_BLOCK_SIGOPS_COST/3};
/** The maximum number of potentially executed legacy signature operations in a single standard tx */
static constexpr unsigned int MAX_TX_LEGACY_SIGOPS{2'500};
/** Default for -incrementalrelayfee, which sets the minimum feerate increase for mempool limiting or replacement **/
static constexpr unsigned int DEFAULT_INCREMENTAL_RELAY_FEE{1000};
static constexpr CAmount CORE_INCREMENTAL_RELAY_FEE{100};
/** Default for -maxscriptsize */
static constexpr unsigned int DEFAULT_SCRIPT_SIZE_POLICY_LIMIT{1650};
/** Default for -bytespersigop */
static constexpr unsigned int DEFAULT_BYTES_PER_SIGOP{20};
/** Default for -bytespersigopstrict */
static constexpr unsigned int DEFAULT_BYTES_PER_SIGOP_STRICT{20};
/** Default for -datacarriercost (multiplied by WITNESS_SCALE_FACTOR) */
static constexpr unsigned int DEFAULT_WEIGHT_PER_DATA_BYTE{4};
/** Default for -rejecttokens.
 * BTX is a financial-only chain: runes/OLGA-style token overlays are rejected at
 * relay by default (see the inscription-elimination plan, Pillar 6). */
static constexpr bool DEFAULT_REJECT_TOKENS{true};

// NOTE: Changes to these three require manually adjusting doc in init.cpp
/** Default for -permitephemeral=send */
static constexpr bool DEFAULT_PERMITEPHEMERAL_SEND{false};
/** Default for -permitephemeral=dust */
static constexpr bool DEFAULT_PERMITEPHEMERAL_DUST{false};
/** Default for -permitephemeral=anchor */
static constexpr bool DEFAULT_PERMITEPHEMERAL_ANCHOR{true};

/** Default for -permitbareanchor */
static constexpr bool DEFAULT_PERMITBAREANCHOR{true};
/** Default for -permitbarepubkey */
static constexpr bool DEFAULT_PERMIT_BAREPUBKEY{false};
/** Default for -permitbaremultisig */
static constexpr bool DEFAULT_PERMIT_BAREMULTISIG{false};
/** Default for -rejectparasites */
static constexpr bool DEFAULT_REJECT_PARASITES{true};
/** The maximum number of witness stack items in a standard P2WSH script */
static constexpr unsigned int MAX_STANDARD_P2WSH_STACK_ITEMS{100};
/** The maximum size in bytes of each witness stack item in a standard P2WSH script */
static constexpr unsigned int MAX_STANDARD_P2WSH_STACK_ITEM_SIZE{80};
/** The maximum size in bytes of each witness stack item in a standard BIP 342 script (Taproot, leaf version 0xc0) */
static constexpr unsigned int MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE{80};
/** The maximum size in bytes of a standard witnessScript */
static constexpr unsigned int MAX_STANDARD_P2WSH_SCRIPT_SIZE{3600};
/** The maximum size of a standard ScriptSig */
static constexpr unsigned int MAX_STANDARD_SCRIPTSIG_SIZE{1650};
/** Min feerate for defining dust.
 * Changing the dust limit changes which transactions are
 * standard and should be done with care and ideally rarely. It makes sense to
 * only increase the dust limit after prior releases were already not creating
 * outputs below the new threshold */
static constexpr unsigned int DUST_RELAY_TX_FEE{3000};
static const std::string DEFAULT_DUST_DYNAMIC{"off"};
static const int DEFAULT_DUST_RELAY_MULTIPLIER{3'000};
static const std::string DEFAULT_SPKREUSE{"allow"};
/** Default for -minrelaytxfee, minimum relay fee for transactions */
static constexpr unsigned int DEFAULT_MIN_RELAY_TX_FEE{1000};
/** Additional absolute fee premium required for shielded transactions (sat). */
static constexpr CAmount MIN_SHIELDED_RELAY_FEE_PREMIUM{5'000};
/** Policy-only verification units charged to recovery-exit transactions for
 * relay and wallet fee estimation. Recovery exits do not carry a shielded
 * proof envelope, but their membership/ownership checks are CPU-expensive.
 * This does not affect consensus block validity. */
static constexpr uint64_t RECOVERY_EXIT_POLICY_VERIFY_UNITS{16'000};
/** Default for -limitancestorcount, max number of in-mempool ancestors.
 * Raised from 25 to 100 to accommodate PQ multisig migration chains where
 * change outputs feed subsequent transactions before blocks are mined. */
static constexpr unsigned int DEFAULT_ANCESTOR_LIMIT{100};
/** Default for -limitancestorsize, maximum kilobytes of tx + all in-mempool ancestors */
static constexpr unsigned int DEFAULT_ANCESTOR_SIZE_LIMIT_KVB{1210};
/** Default for -limitdescendantcount, max number of in-mempool descendants */
static constexpr unsigned int DEFAULT_DESCENDANT_LIMIT{100};
/** Default for -limitdescendantsize, maximum kilobytes of in-mempool descendants */
static constexpr unsigned int DEFAULT_DESCENDANT_SIZE_LIMIT_KVB{1210};
/** Default for -datacarrier.
 * BTX is a financial-only chain: non-coinbase OP_RETURN data-carrier outputs are
 * non-standard at relay by default (see the inscription-elimination plan, Pillar
 * 6), ahead of the consensus rule. With this off, max_datacarrier_bytes defaults
 * to nullopt so any OP_RETURN output is non-standard. The coinbase witness
 * commitment is produced by the miner and never relayed as a standalone tx, so
 * this does not affect block production. */
static const bool DEFAULT_ACCEPT_DATACARRIER = false;
/**
 * Default setting for -datacarriersize. 80 bytes of data, +1 for OP_RETURN,
 * +2 for the pushdata opcodes.
 */
/** Default for -permitbaredatacarrier */
static const bool DEFAULT_PERMITBAREDATACARRIER{false};
static const unsigned int MAX_OP_RETURN_RELAY = 83;
/** Default for -datacarrierfullcount */
static constexpr bool DEFAULT_DATACARRIER_FULLCOUNT{true};
/**
 * An extra transaction can be added to a package, as long as it only has one
 * ancestor and is no larger than this. Not really any reason to make this
 * configurable as it doesn't materially change DoS parameters.
 */
static constexpr unsigned int EXTRA_DESCENDANT_TX_SIZE_LIMIT{10000};
/**
 * A transaction of MAX_STANDARD_TX_WEIGHT must fit the default ancestor and
 * descendant size limits with room for one child of up to
 * EXTRA_DESCENDANT_TX_SIZE_LIMIT. Otherwise the wallet refuses its own
 * standard sends and nobody can bump a large transaction with a child. A
 * signed one-input P2MR child is several kvB (an ML-DSA input is about
 * 3.8 kB; an SLH-DSA input is 10,000 vB at the default -bytespersigop), so a
 * margin of 1 kvB over the largest standard transaction is not enough.
 */
static_assert(DEFAULT_ANCESTOR_SIZE_LIMIT_KVB * 1000 >= MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR + EXTRA_DESCENDANT_TX_SIZE_LIMIT);
static_assert(DEFAULT_DESCENDANT_SIZE_LIMIT_KVB * 1000 >= MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR + EXTRA_DESCENDANT_TX_SIZE_LIMIT);

/**
 * Maximum number of ephemeral dust outputs allowed.
 */
static constexpr unsigned int MAX_DUST_OUTPUTS_PER_TX{1};

/**
 * Mandatory script verification flags that all new transactions must comply with for
 * them to be valid. Failing one of these tests may trigger a DoS ban;
 * see CheckInputScripts() for details.
 *
 * Note that this does not affect consensus validity; see GetBlockScriptFlags()
 * for that.
 */
static constexpr unsigned int MANDATORY_SCRIPT_VERIFY_FLAGS{SCRIPT_VERIFY_P2SH |
                                                             SCRIPT_VERIFY_DERSIG |
                                                             SCRIPT_VERIFY_NULLDUMMY |
                                                             SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                                             SCRIPT_VERIFY_CHECKSEQUENCEVERIFY |
                                                             SCRIPT_VERIFY_WITNESS |
                                                             SCRIPT_VERIFY_TAPROOT |
                                                             SCRIPT_VERIFY_CHECKTEMPLATEVERIFY |
                                                             SCRIPT_VERIFY_CHECKSIGFROMSTACK};

/**
 * Standard script verification flags that standard transactions will comply
 * with. However we do not ban/disconnect nodes that forward txs violating
 * the additional (non-mandatory) rules here, to improve forwards and
 * backwards compatibility.
 */
static constexpr unsigned int STANDARD_SCRIPT_VERIFY_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS |
                                                             SCRIPT_VERIFY_STRICTENC |
                                                             SCRIPT_VERIFY_MINIMALDATA |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS |
                                                             SCRIPT_VERIFY_CLEANSTACK |
                                                             SCRIPT_VERIFY_MINIMALIF |
                                                             SCRIPT_VERIFY_NULLFAIL |
                                                             SCRIPT_VERIFY_LOW_S |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM |
                                                             SCRIPT_VERIFY_WITNESS_PUBKEYTYPE |
                                                             SCRIPT_VERIFY_CONST_SCRIPTCODE |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION |
                                                             SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE |
                                                             SCRIPT_VERIFY_P2MR_HTLC_PREIMAGE32};

/** For convenience, standard but not mandatory verify flags. */
static constexpr unsigned int STANDARD_NOT_MANDATORY_VERIFY_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS & ~MANDATORY_SCRIPT_VERIFY_FLAGS};

/** Used as the flags parameter to sequence and nLocktime checks in non-consensus code. */
static constexpr unsigned int STANDARD_LOCKTIME_VERIFY_FLAGS{LOCKTIME_VERIFY_SEQUENCE};

typedef std::unordered_set<std::string> ignore_rejects_type;
static const ignore_rejects_type empty_ignore_rejects{};

CAmount GetDustThreshold(const CTxOut& txout, const CFeeRate& dustRelayFee);

bool IsDust(const CTxOut& txout, const CFeeRate& dustRelayFee);

bool IsStandard(const CScript& scriptPubKey, const std::optional<unsigned>& max_datacarrier_bytes, TxoutType& whichType);

/** Get the vout index numbers of all dust outputs */
std::vector<uint32_t> GetDust(const CTransaction& tx, CFeeRate dust_relay_rate);

// Changing the default transaction version requires a two step process: first
// adapting relay policy by bumping TX_MAX_STANDARD_VERSION, and then later
// allowing the new transaction version in the wallet/RPC.
static constexpr decltype(CTransaction::version) TX_MAX_STANDARD_VERSION{3};

/**
* Check for standard transaction types
* @return True if all outputs (scriptPubKeys) use only standard transaction forms
*/
bool IsStandardTx(const CTransaction& tx, const kernel::MemPoolOptions& opts, std::string& out_reason, const ignore_rejects_type& ignore_rejects=empty_ignore_rejects);
/**
* Check for standard transaction types
* @param[in] mapInputs       Map of previous transactions that have outputs we're spending
* @return True if all inputs (scriptSigs) use only standard transaction forms
*/
bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs, const kernel::MemPoolOptions& opts, const std::string& reason_prefix, std::string& out_reason, const ignore_rejects_type& ignore_rejects=empty_ignore_rejects);

/**
* Check if the transaction is over standard P2WSH resources limit:
* 3600bytes witnessScript size, 80bytes per witness stack element, 100 witness stack elements
* These limits are adequate for multisignatures up to n-of-100 using OP_CHECKSIG, OP_ADD, and OP_EQUAL.
*
* Also enforce a maximum stack item size limit and no annexes for tapscript spends.
*/
bool IsWitnessStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs, const std::string& reason_prefix, std::string& out_reason, const ignore_rejects_type& ignore_rejects=empty_ignore_rejects);

/**
 * Consensus-stable P2MR financial-witness allowlist used by the
 * content-elimination hard fork. Unlike IsWitnessStandard(), this must not
 * depend on mutable node policy such as -maxscriptsize. Any semantic change to
 * this function requires an explicitly coordinated consensus upgrade.
 */
bool IsFinancialP2MRWitness(const CTransaction& tx, const CCoinsViewCache& mapInputs, const std::string& reason_prefix, std::string& out_reason);
/**
 * Check whether this transaction spends any witness program but P2A, including not-yet-defined ones.
 * May return `false` early for consensus-invalid transactions.
 */
bool SpendsNonAnchorWitnessProg(const CTransaction& tx, const CCoinsViewCache& prevouts);

/** Compute the virtual transaction size (weight reinterpreted as bytes). */
int64_t GetVirtualTransactionSize(int64_t nWeight, int64_t nSigOpCost, unsigned int bytes_per_sigop);
int64_t GetVirtualTransactionSize(const CTransaction& tx, int64_t nSigOpCost, unsigned int bytes_per_sigop);
int64_t GetVirtualTransactionInputSize(const CTxIn& tx, int64_t nSigOpCost, unsigned int bytes_per_sigop);

static inline int64_t GetVirtualTransactionSize(const CTransaction& tx)
{
    return GetVirtualTransactionSize(tx, 0, 0);
}

static inline int64_t GetVirtualTransactionInputSize(const CTxIn& tx)
{
    return GetVirtualTransactionInputSize(tx, 0, 0);
}

std::pair<CScript, unsigned int> GetScriptForTransactionInput(CScript prevScript, const CTxIn&);

std::pair<size_t, size_t> DatacarrierBytes(const CTransaction& tx, const CCoinsViewCache& view);

/** Policy proxy weight for shielded transactions after dominant-resource normalization.
 * Does not include any view-dependent datacarrier surcharges. */
int64_t GetShieldedPolicyWeight(const CTransaction& tx);
/** Policy virtual size used for shielded relay/mining fee checks. */
int64_t GetShieldedRelayVirtualSize(const CTransaction& tx);

int32_t CalculateExtraTxWeight(const CTransaction& tx, const CCoinsViewCache& view, const unsigned int weight_per_data_byte);

#endif // BITCOIN_POLICY_POLICY_H
