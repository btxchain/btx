// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_SIGN_H
#define BITCOIN_SCRIPT_SIGN_H

#include <attributes.h>
#include <coins.h>
#include <hash.h>
#include <pqkey.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/keyorigin.h>
#include <script/signingprovider.h>
#include <uint256.h>

#include <map>
#include <optional>
#include <tuple>
#include <vector>

class CKey;
class CKeyID;
class CScript;
class CTransaction;
class SigningProvider;

struct bilingual_str;
struct CMutableTransaction;

/** Interface for signature creators. */
class BaseSignatureCreator {
public:
    virtual ~BaseSignatureCreator() = default;
    virtual const BaseSignatureChecker& Checker() const =0;

    /** Create a singular (non-script) signature. */
    virtual bool CreateSig(const SigningProvider& provider, std::vector<unsigned char>& vchSig, const CKeyID& keyid, const CScript& scriptCode, SigVersion sigversion) const =0;
    virtual bool CreateSchnorrSig(const SigningProvider& provider, std::vector<unsigned char>& sig, const XOnlyPubKey& pubkey, const uint256* leaf_hash, const uint256* merkle_root, SigVersion sigversion) const =0;
    virtual bool CreatePQSig(const SigningProvider& provider, std::vector<unsigned char>& sig, Span<const unsigned char> pubkey, PQAlgorithm algo, const uint256& leaf_hash, SigVersion sigversion) const =0;
    /** Whether SLH-DSA signatures should be produced/checked as finalized FIPS-205
     *  (pure mode) rather than legacy round-3.x SPHINCS+. Set by the wallet from
     *  the target validation height at/after the C-002 activation. */
    virtual bool SlhdsaFips205() const { return false; }
    /** Whether a selected htlc_sha256 claim leaf may be signed before its
     *  preimage is known. Off unless the caller opts in. */
    virtual bool HtlcPresign() const { return false; }
};

/** A signature creator for transactions. */
class MutableTransactionSignatureCreator : public BaseSignatureCreator
{
    const CMutableTransaction& m_txto;
    unsigned int nIn;
    int nHashType;
    CAmount amount;
    const MutableTransactionSignatureChecker checker;
    const PrecomputedTransactionData* m_txdata;
    bool m_slhdsa_fips205{false};
    bool m_htlc_presign{false};

public:
    MutableTransactionSignatureCreator(const CMutableTransaction& tx LIFETIMEBOUND, unsigned int input_idx, const CAmount& amount, int hash_type);
    MutableTransactionSignatureCreator(const CMutableTransaction& tx LIFETIMEBOUND, unsigned int input_idx, const CAmount& amount, const PrecomputedTransactionData* txdata, int hash_type);
    const BaseSignatureChecker& Checker() const override { return checker; }
    bool CreateSig(const SigningProvider& provider, std::vector<unsigned char>& vchSig, const CKeyID& keyid, const CScript& scriptCode, SigVersion sigversion) const override;
    bool CreateSchnorrSig(const SigningProvider& provider, std::vector<unsigned char>& sig, const XOnlyPubKey& pubkey, const uint256* leaf_hash, const uint256* merkle_root, SigVersion sigversion) const override;
    bool CreatePQSig(const SigningProvider& provider, std::vector<unsigned char>& sig, Span<const unsigned char> pubkey, PQAlgorithm algo, const uint256& leaf_hash, SigVersion sigversion) const override;
    bool SlhdsaFips205() const override { return m_slhdsa_fips205; }
    /** Enable FIPS-205 SLH-DSA signing for this creator (set from the target
     *  validation height at/after the C-002 activation). */
    void SetSlhdsaFips205(bool enabled) { m_slhdsa_fips205 = enabled; }
    bool HtlcPresign() const override { return m_htlc_presign; }
    /** Sign a selected htlc_sha256 claim leaf (not htlc_sha256_legacy)
     *  without its preimage. The leaf signature does not commit to the
     *  preimage, so the input stays incomplete until a matching PSBT_IN_SHA256
     *  entry is added and the PSBT is finalized. Callers allow this only with
     *  SIGHASH_DEFAULT or SIGHASH_ALL. */
    void SetHtlcPresign(bool enabled) { m_htlc_presign = enabled; }
};

/** A signature checker that accepts all signatures */
extern const BaseSignatureChecker& DUMMY_CHECKER;
/** A signature creator that just produces 71-byte empty signatures. */
extern const BaseSignatureCreator& DUMMY_SIGNATURE_CREATOR;
/** A signature creator that just produces 72-byte empty signatures. */
extern const BaseSignatureCreator& DUMMY_MAXIMUM_SIGNATURE_CREATOR;

typedef std::pair<CPubKey, std::vector<unsigned char>> SigPair;

// This struct contains information from a transaction input and also contains signatures for that input.
// The information contained here can be used to create a signature and is also filled by ProduceSignature
// in order to construct final scriptSigs and scriptWitnesses.
struct SignatureData {
    bool complete = false; ///< Stores whether the scriptSig and scriptWitness are complete
    bool witness = false; ///< Stores whether the input this SigData corresponds to is a witness input
    CScript scriptSig; ///< The scriptSig of an input. Contains complete signatures or the traditional partial signatures format
    CScript redeem_script; ///< The redeemScript (if any) for the input
    CScript witness_script; ///< The witnessScript (if any) for the input. witnessScripts are used in P2WSH outputs.
    CScriptWitness scriptWitness; ///< The scriptWitness of an input. Contains complete signatures or the traditional partial signatures format. scriptWitness is part of a transaction input per BIP 144.
    TaprootSpendData tr_spenddata; ///< Taproot spending data.
    std::optional<TaprootBuilder> tr_builder; ///< Taproot tree used to build tr_spenddata.
    std::map<CKeyID, SigPair> signatures; ///< BIP 174 style partial signatures for the input. May contain all signatures necessary for producing a final scriptSig or scriptWitness.
    std::map<CKeyID, std::pair<CPubKey, KeyOriginInfo>> misc_pubkeys;
    std::map<std::vector<unsigned char>, CPQKey, ShortestVectorFirstComparator> pq_keys;
    std::vector<unsigned char> taproot_key_path_sig; /// Schnorr signature for key path spending
    std::map<std::pair<XOnlyPubKey, uint256>, std::vector<unsigned char>> taproot_script_sigs; ///< (Partial) schnorr signatures, indexed by XOnlyPubKey and leaf_hash.
    std::map<XOnlyPubKey, std::pair<std::set<uint256>, KeyOriginInfo>> taproot_misc_pubkeys; ///< Miscellaneous Taproot pubkeys involved in this input along with their leaf script hashes and key origin data. Also includes the Taproot internal key (may have no leaf script hashes).
    std::map<CKeyID, XOnlyPubKey> tap_pubkeys; ///< Misc Taproot pubkeys involved in this input, by hash. (Equivalent of misc_pubkeys but for Taproot.)
    P2MRSpendData p2mr_spenddata; ///< P2MR leaf scripts and control blocks.
    std::map<std::pair<uint256, std::vector<unsigned char>>, std::vector<unsigned char>> p2mr_script_sigs; ///< P2MR CHECKSIG signatures indexed by (leaf_hash, pubkey).
    std::map<std::pair<uint256, std::vector<unsigned char>>, std::vector<unsigned char>> p2mr_csfs_sigs; ///< CSFS signatures indexed by (leaf_hash, pubkey).
    std::map<std::pair<uint256, std::vector<unsigned char>>, std::vector<unsigned char>> p2mr_csfs_msgs; ///< CSFS messages indexed by (leaf_hash, pubkey).
    std::vector<unsigned char> p2mr_leaf_script; ///< Selected P2MR leaf script for single-leaf PSBT flow.
    std::vector<unsigned char> p2mr_control_block; ///< Selected P2MR control block for single-leaf PSBT flow.
    std::optional<PQAlgorithm> preferred_pq_signing_algo; ///< Preferred PQ algorithm for P2MR leaf selection.
    std::vector<CKeyID> missing_pubkeys; ///< KeyIDs of pubkeys which could not be found
    std::vector<CKeyID> missing_sigs; ///< KeyIDs of pubkeys for signatures which could not be found
    bool missing_p2mr_sig{false}; ///< Whether a P2MR leaf that has everything else lacks a signature
    uint160 missing_redeem_script; ///< ScriptID of the missing redeemScript (if any)
    uint256 missing_witness_script; ///< SHA256 of the missing witnessScript (if any)
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> sha256_preimages; ///< Mapping from a SHA256 hash to its preimage provided to solve a Script
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> hash256_preimages; ///< Mapping from a HASH256 hash to its preimage provided to solve a Script
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> ripemd160_preimages; ///< Mapping from a RIPEMD160 hash to its preimage provided to solve a Script
    std::map<std::vector<uint8_t>, std::vector<uint8_t>> hash160_preimages; ///< Mapping from a HASH160 hash to its preimage provided to solve a Script

    SignatureData() = default;
    explicit SignatureData(const CScript& script) : scriptSig(script) {}
    void MergeSignatureData(SignatureData sigdata);
};

/** Produce a script signature using a generic signature creator. */
bool ProduceSignature(const SigningProvider& provider, const BaseSignatureCreator& creator, const CScript& scriptPubKey, SignatureData& sigdata);

/** Extract signature data from a transaction input, and insert it.
 *  P2MR signatures and CTV hashes can only be checked with txdata built from
 *  the spent outputs; without it such an input is never complete.
 *  slhdsa_fips205 checks SLH-DSA signatures as FIPS-205. */
SignatureData DataFromTransaction(const CMutableTransaction& tx, unsigned int nIn, const CTxOut& txout, const PrecomputedTransactionData* txdata = nullptr, bool slhdsa_fips205 = false);
void UpdateInput(CTxIn& input, const SignatureData& data);

/** Check whether a scriptPubKey is known to be segwit. */
bool IsSegWitOutput(const SigningProvider& provider, const CScript& script);

/** Return the largest standard input weight for any canonical P2MR leaf/control
 *  path committed by scriptPubKey and described by provider. This is a
 *  metadata-only calculation: it never creates or verifies a signature.
 *  If sigop_cost is set, it receives the largest witness sigop cost of any
 *  committed leaf. The two maxima may come from different leaves, so together
 *  they bound the sigop-adjusted vsize of whichever leaf is spent. */
std::optional<int64_t> CalculateMaximumP2MRInputWeight(
    const CScript& script_pubkey,
    const SigningProvider& provider,
    int64_t* sigop_cost = nullptr);

/** Return the input weight of the canonical P2MR path the wallet would select
 *  with the private PQ keys exposed by provider and the requested algorithm.
 *  This mirrors SignP2MR's key-path priority without creating signatures.
 *  Message/preimage-dependent CSFS paths are deliberately not selected.
 *  If sigop_cost is set, it receives the witness sigop cost of the selected
 *  leaf, which policy turns into virtual size via -bytespersigop. If
 *  selected_leaf is set, it receives the script of that leaf. */
std::optional<int64_t> CalculateSelectedP2MRInputWeight(
    const CScript& script_pubkey,
    const SigningProvider& provider,
    std::optional<PQAlgorithm> preferred_algo = std::nullopt,
    int64_t* sigop_cost = nullptr,
    std::vector<unsigned char>* selected_leaf = nullptr);

/** Return the input weight and witness sigop cost of an explicitly selected
 *  P2MR leaf (by leaf index or leaf script). When allow_watch_only is false,
 *  the provider must hold the private PQ key(s) needed to spend the leaf. */
std::optional<int64_t> CalculateSpecificP2MRLeafInputWeight(
    const CScript& script_pubkey,
    const SigningProvider& provider,
    std::optional<uint32_t> leaf_index,
    Span<const unsigned char> leaf_script,
    std::optional<PQAlgorithm> preferred_algo = std::nullopt,
    bool allow_watch_only = false,
    int64_t* sigop_cost = nullptr);

/** Return whether validated provider metadata commits at least one canonical
 *  key-signature path that a generic wallet transaction can satisfy. Message,
 *  preimage, and fixed-template paths are deliberately excluded. */
bool HasGenericP2MRSigningPath(
    const CScript& script_pubkey,
    const SigningProvider& provider);

/** True when this P2MR tree is a swap, escrow, or HTLC. The refund leaf of
 *  such a tree is a generic CLTV checksig, so a wallet that holds that key
 *  could otherwise select the coin for an ordinary send after the lock
 *  matures. Dedicated claim and refund RPCs still spend a caller-selected
 *  input. Returns false when the script is not P2MR or spend data is missing. */
bool IsP2MRReservedContractOutput(
    const CScript& script_pubkey,
    const SigningProvider& provider);

/** Conservative standard-policy fallback for a P2MR input whose exact
 *  metadata is unavailable. */
int64_t GetMaximumStandardP2MRInputWeight();

/** The timelock a P2MR leaf script starts with, if any. */
struct P2MRLeafTimelock {
    std::optional<int64_t> cltv; //!< operand of OP_CHECKLOCKTIMEVERIFY
    std::optional<int64_t> csv;  //!< operand of OP_CHECKSEQUENCEVERIFY
};
P2MRLeafTimelock GetP2MRLeafTimelock(Span<const unsigned char> leaf_script);

struct P2MRTimelockedInput {
    unsigned int input_index;
    std::vector<unsigned char> leaf_script;
};

bool CheckP2MRTimelockedTransaction(const CTransaction& tx, Span<const P2MRTimelockedInput> inputs, bilingual_str& error);
bool PrepareP2MRTimelockedTransaction(CMutableTransaction& tx, Span<const P2MRTimelockedInput> inputs, bilingual_str& error);

/** Old and new transaction fields when a signer opts in to raising a P2MR timelock. */
struct P2MRTimelockAdjustment {
    bool changed{false};
    uint256 txid_before;
    uint256 txid_after;
    uint32_t locktime_before{0};
    uint32_t locktime_after{0};
    int32_t version_before{0};
    int32_t version_after{0};
    /** Input index, previous nSequence, new nSequence. Only inputs that changed. */
    std::vector<std::tuple<unsigned int, uint32_t, uint32_t>> sequences;
};

void RecordP2MRTimelockAdjustment(const CMutableTransaction& before, const CMutableTransaction& after, P2MRTimelockAdjustment& out);

/**
 * Why an unsigned P2MR input must not be reported as success.
 * produced_p2mr_signature is true when this signer stored a leaf signature.
 * known_leaf_count is the descriptor leaf count when known, otherwise 0.
 * htlc_presign names why an opted-in presign of the claim leaf left it unsigned.
 * Returns true and sets error when the input must be rejected.
 */
bool ExplainUnsignedP2MRInput(const std::vector<unsigned char>& leaf_script,
                              size_t known_leaf_count,
                              const std::map<std::vector<unsigned char>, std::vector<unsigned char>>& sha256_preimages,
                              bool produced_p2mr_signature,
                              bilingual_str& error,
                              bool htlc_presign = false);

/** Sign the CMutableTransaction.
 *  adjust_timelocks keeps the historical behavior of raising nSequence, nLockTime,
 *  and version to satisfy a selected csv/cltv/refund leaf before signing.
 *  When false, a mismatch is an input error that names the required value.
 */
bool SignTransaction(CMutableTransaction& mtx, const SigningProvider* provider, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors, std::optional<CAmount>* inputs_amount_sum = nullptr, std::optional<PQAlgorithm> preferred_pq_signing_algo = std::nullopt, bool slhdsa_fips205 = false, bool adjust_timelocks = true, P2MRTimelockAdjustment* timelock_adjustment = nullptr);

#endif // BITCOIN_SCRIPT_SIGN_H
