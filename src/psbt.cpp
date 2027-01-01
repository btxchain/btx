// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <psbt.h>

#include <algorithm>

#include <node/types.h>
#include <policy/policy.h>
#include <script/signingprovider.h>
#include <tinyformat.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/translation.h>

namespace {
bool IsDefinedP2MRSighashType(const uint8_t hash_type)
{
    const uint8_t base_type = hash_type & ~SIGHASH_ANYONECANPAY;
    return base_type == SIGHASH_ALL || base_type == SIGHASH_NONE || base_type == SIGHASH_SINGLE;
}

bool IsWellFormedP2MRPartialSig(const std::vector<unsigned char>& sig, const size_t pubkey_size)
{
    const size_t expected_sig_size =
        pubkey_size == MLDSA44_PUBKEY_SIZE ? MLDSA44_SIGNATURE_SIZE :
        pubkey_size == SLHDSA128S_PUBKEY_SIZE ? SLHDSA128S_SIGNATURE_SIZE :
        0;
    if (expected_sig_size == 0) return false;
    if (sig.size() == expected_sig_size) return true;
    return sig.size() == expected_sig_size + 1 && IsDefinedP2MRSighashType(sig.back());
}

} // namespace

bool IsValidP2MRPartialSigForInput(const PartiallySignedTransaction& psbt,
                                   const size_t input_index,
                                   const std::pair<uint256, std::vector<unsigned char>>& leaf_pubkey,
                                   const std::vector<unsigned char>& sig,
                                   const PrecomputedTransactionData& txdata,
                                   const bool slhdsa_fips205)
{
    const std::vector<unsigned char>& pubkey = leaf_pubkey.second;
    const PQAlgorithm algo =
        pubkey.size() == MLDSA44_PUBKEY_SIZE ? PQAlgorithm::ML_DSA_44 :
        pubkey.size() == SLHDSA128S_PUBKEY_SIZE ? PQAlgorithm::SLH_DSA_128S :
        PQAlgorithm::ML_DSA_44; // Placeholder, handled by size checks below.
    if (pubkey.size() != MLDSA44_PUBKEY_SIZE && pubkey.size() != SLHDSA128S_PUBKEY_SIZE) return false;

    const size_t expected_sig_size = algo == PQAlgorithm::ML_DSA_44 ? MLDSA44_SIGNATURE_SIZE : SLHDSA128S_SIGNATURE_SIZE;
    uint8_t hash_type = SIGHASH_DEFAULT;
    Span<const unsigned char> sig_to_check{sig};
    if (sig_to_check.size() == expected_sig_size + 1) {
        hash_type = sig_to_check.back();
        sig_to_check = sig_to_check.first(expected_sig_size);
        if (!IsDefinedP2MRSighashType(hash_type)) return false;
    } else if (sig_to_check.size() != expected_sig_size) {
        return false;
    }

    CTxOut utxo;
    if (!psbt.GetInputUTXO(utxo, input_index)) return false;

    MutableTransactionSignatureCreator creator(*psbt.tx, input_index, utxo.nValue, &txdata, SIGHASH_DEFAULT);
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = leaf_pubkey.first;
    return creator.Checker().CheckPQSignature(sig_to_check, pubkey, algo, hash_type, SigVersion::P2MR, execdata, slhdsa_fips205);
}

namespace {
void CanonicalizeP2MRPartialSigs(PartiallySignedTransaction& out, const std::vector<PartiallySignedTransaction>& psbtxs, const bool slhdsa_fips205)
{
    const PrecomputedTransactionData txdata = PrecomputePSBTData(out);
    for (size_t input_index = 0; input_index < out.inputs.size(); ++input_index) {
        auto& out_input = out.inputs.at(input_index);
        if (out_input.m_p2mr_pq_sigs.empty()) continue;

        // Prefer a deterministic, cryptographically-valid candidate for each (leaf_hash,pubkey),
        // independent of the order PSBTs are combined.
        for (auto& [leaf_pubkey, out_sig] : out_input.m_p2mr_pq_sigs) {
            std::vector<unsigned char> best_sig;
            bool have_best = false;

            for (const auto& psbt : psbtxs) {
                const auto& in = psbt.inputs.at(input_index);
                const auto it = in.m_p2mr_pq_sigs.find(leaf_pubkey);
                if (it == in.m_p2mr_pq_sigs.end()) continue;
                if (!IsValidP2MRPartialSigForInput(out, input_index, leaf_pubkey, it->second, txdata, slhdsa_fips205)) continue;

                if (!have_best || std::lexicographical_compare(it->second.begin(), it->second.end(),
                                                               best_sig.begin(), best_sig.end())) {
                    best_sig = it->second;
                    have_best = true;
                }
            }

            if (have_best) out_sig = std::move(best_sig);
        }
    }
}
} // namespace

PartiallySignedTransaction::PartiallySignedTransaction(const CMutableTransaction& tx) : tx(tx)
{
    inputs.resize(tx.vin.size());
    outputs.resize(tx.vout.size());
}

bool PartiallySignedTransaction::IsNull() const
{
    return !tx && inputs.empty() && outputs.empty() && unknown.empty();
}

bool PartiallySignedTransaction::Merge(const PartiallySignedTransaction& psbt)
{
    // Prohibited to merge two PSBTs over different transactions
    if (tx->GetHash() != psbt.tx->GetHash()) {
        return false;
    }

    try {
        for (unsigned int i = 0; i < inputs.size(); ++i) {
            inputs[i].Merge(psbt.inputs[i]);
        }
        for (unsigned int i = 0; i < outputs.size(); ++i) {
            outputs[i].Merge(psbt.outputs[i]);
        }
    } catch (const std::exception&) {
        return false;
    }
    MergeGlobalXPubs(psbt);
    m_proprietary.insert(psbt.m_proprietary.begin(), psbt.m_proprietary.end());
    unknown.insert(psbt.unknown.begin(), psbt.unknown.end());

    return true;
}

void PartiallySignedTransaction::MergeGlobalXPubs(const PartiallySignedTransaction& psbt)
{
    for (const auto& [origin, xpubs] : psbt.m_xpubs) {
        for (const CExtPubKey& xpub : xpubs) {
            const bool known{std::ranges::any_of(m_xpubs, [&](const auto& entry) { return entry.second.contains(xpub); })};
            if (!known) m_xpubs[origin].insert(xpub);
        }
    }
}

bool PartiallySignedTransaction::AddInput(const CTxIn& txin, PSBTInput& psbtin)
{
    if (std::find(tx->vin.begin(), tx->vin.end(), txin) != tx->vin.end()) {
        return false;
    }
    tx->vin.push_back(txin);
    psbtin.partial_sigs.clear();
    psbtin.m_tap_key_sig.clear();
    psbtin.m_tap_script_sigs.clear();
    // A CSFS signature commits to a message, not to the transaction: keep it.
    psbtin.m_p2mr_pq_sigs.clear();
    psbtin.final_script_sig.clear();
    psbtin.final_script_witness.SetNull();
    inputs.push_back(psbtin);
    return true;
}

bool PartiallySignedTransaction::AddOutput(const CTxOut& txout, const PSBTOutput& psbtout)
{
    tx->vout.push_back(txout);
    outputs.push_back(psbtout);
    return true;
}

bool PartiallySignedTransaction::GetInputUTXO(CTxOut& utxo, int input_index) const
{
    const PSBTInput& input = inputs[input_index];
    uint32_t prevout_index = tx->vin[input_index].prevout.n;
    if (input.non_witness_utxo) {
        if (prevout_index >= input.non_witness_utxo->vout.size()) {
            return false;
        }
        if (input.non_witness_utxo->GetHash() != tx->vin[input_index].prevout.hash) {
            return false;
        }
        utxo = input.non_witness_utxo->vout[prevout_index];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
    } else {
        return false;
    }
    return true;
}

bool PSBTInput::IsNull() const
{
    return !non_witness_utxo && witness_utxo.IsNull() && partial_sigs.empty() &&
           unknown.empty() && hd_keypaths.empty() && redeem_script.empty() &&
           witness_script.empty() && m_p2mr_leaf_script.empty() &&
           m_p2mr_control_block.empty() && m_p2mr_pq_sigs.empty() &&
           m_p2mr_bip32_paths.empty() && m_p2mr_merkle_root.IsNull() &&
           m_p2mr_csfs_msgs.empty() && m_p2mr_csfs_sigs.empty();
}

void PSBTInput::FillSignatureData(SignatureData& sigdata) const
{
    if (!final_script_sig.empty()) {
        sigdata.scriptSig = final_script_sig;
        sigdata.complete = true;
    }
    if (!final_script_witness.IsNull()) {
        sigdata.scriptWitness = final_script_witness;
        sigdata.complete = true;
    }
    if (sigdata.complete) {
        return;
    }

    sigdata.signatures.insert(partial_sigs.begin(), partial_sigs.end());
    if (!redeem_script.empty()) {
        sigdata.redeem_script = redeem_script;
    }
    if (!witness_script.empty()) {
        sigdata.witness_script = witness_script;
    }
    for (const auto& key_pair : hd_keypaths) {
        sigdata.misc_pubkeys.emplace(key_pair.first.GetID(), key_pair);
    }
    if (!m_tap_key_sig.empty()) {
        sigdata.taproot_key_path_sig = m_tap_key_sig;
    }
    for (const auto& [pubkey_leaf, sig] : m_tap_script_sigs) {
        sigdata.taproot_script_sigs.emplace(pubkey_leaf, sig);
    }
    if (!m_tap_internal_key.IsNull()) {
        sigdata.tr_spenddata.internal_key = m_tap_internal_key;
    }
    if (!m_tap_merkle_root.IsNull()) {
        sigdata.tr_spenddata.merkle_root = m_tap_merkle_root;
    }
    for (const auto& [leaf_script, control_block] : m_tap_scripts) {
        sigdata.tr_spenddata.scripts.emplace(leaf_script, control_block);
    }
    for (const auto& [pubkey, leaf_origin] : m_tap_bip32_paths) {
        sigdata.taproot_misc_pubkeys.emplace(pubkey, leaf_origin);
        sigdata.tap_pubkeys.emplace(Hash160(pubkey), pubkey);
    }

    if (!m_p2mr_leaf_script.empty() && !m_p2mr_control_block.empty()) {
        sigdata.p2mr_leaf_script = m_p2mr_leaf_script;
        sigdata.p2mr_control_block = m_p2mr_control_block;
        sigdata.p2mr_spenddata.scripts[m_p2mr_leaf_script].insert(m_p2mr_control_block);
    }
    for (const auto& [key, sig] : m_p2mr_pq_sigs) {
        sigdata.p2mr_script_sigs.emplace(key, sig);
    }
    for (const auto& [key, msg] : m_p2mr_csfs_msgs) {
        sigdata.p2mr_csfs_msgs.emplace(key, msg);
    }
    for (const auto& [key, sig] : m_p2mr_csfs_sigs) {
        sigdata.p2mr_csfs_sigs.emplace(key, sig);
    }

    for (const auto& [hash, preimage] : ripemd160_preimages) {
        sigdata.ripemd160_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : sha256_preimages) {
        sigdata.sha256_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : hash160_preimages) {
        sigdata.hash160_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : hash256_preimages) {
        sigdata.hash256_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
}

void PSBTInput::FromSignatureData(const SignatureData& sigdata)
{
    if (sigdata.complete) {
        partial_sigs.clear();
        hd_keypaths.clear();
        redeem_script.clear();
        witness_script.clear();

        if (!sigdata.scriptSig.empty()) {
            final_script_sig = sigdata.scriptSig;
        }
        if (!sigdata.scriptWitness.IsNull()) {
            final_script_witness = sigdata.scriptWitness;
        }
        return;
    }

    partial_sigs.insert(sigdata.signatures.begin(), sigdata.signatures.end());
    if (redeem_script.empty() && !sigdata.redeem_script.empty()) {
        redeem_script = sigdata.redeem_script;
    }
    if (witness_script.empty() && !sigdata.witness_script.empty()) {
        witness_script = sigdata.witness_script;
    }
    for (const auto& entry : sigdata.misc_pubkeys) {
        hd_keypaths.emplace(entry.second);
    }
    if (!sigdata.taproot_key_path_sig.empty()) {
        m_tap_key_sig = sigdata.taproot_key_path_sig;
    }
    for (const auto& [pubkey_leaf, sig] : sigdata.taproot_script_sigs) {
        m_tap_script_sigs.emplace(pubkey_leaf, sig);
    }
    if (!sigdata.tr_spenddata.internal_key.IsNull()) {
        m_tap_internal_key = sigdata.tr_spenddata.internal_key;
    }
    if (!sigdata.tr_spenddata.merkle_root.IsNull()) {
        m_tap_merkle_root = sigdata.tr_spenddata.merkle_root;
    }
    for (const auto& [leaf_script, control_block] : sigdata.tr_spenddata.scripts) {
        m_tap_scripts.emplace(leaf_script, control_block);
    }
    for (const auto& [pubkey, leaf_origin] : sigdata.taproot_misc_pubkeys) {
        m_tap_bip32_paths.emplace(pubkey, leaf_origin);
    }

    if (!sigdata.p2mr_leaf_script.empty() && !sigdata.p2mr_control_block.empty()) {
        if (m_p2mr_leaf_script.empty() && m_p2mr_control_block.empty()) {
            m_p2mr_leaf_script = sigdata.p2mr_leaf_script;
            m_p2mr_control_block = sigdata.p2mr_control_block;
            m_p2mr_leaf_version = P2MR_LEAF_VERSION;
        }
    } else if (!m_p2mr_leaf_script.empty() && m_p2mr_control_block.empty()) {
        const auto selected = sigdata.p2mr_spenddata.scripts.find(m_p2mr_leaf_script);
        if (selected != sigdata.p2mr_spenddata.scripts.end() && !selected->second.empty()) {
            m_p2mr_control_block = *selected->second.begin();
            m_p2mr_leaf_version = P2MR_LEAF_VERSION;
        }
    } else if (m_p2mr_leaf_script.empty() && m_p2mr_control_block.empty() && sigdata.p2mr_spenddata.scripts.size() == 1) {
        const auto& [script, controls] = *sigdata.p2mr_spenddata.scripts.begin();
        if (controls.size() == 1) {
            m_p2mr_leaf_script = script;
            m_p2mr_control_block = *controls.begin();
            m_p2mr_leaf_version = P2MR_LEAF_VERSION;
        }
    }

    for (const auto& [key, sig] : sigdata.p2mr_script_sigs) {
        // Prefer freshly-produced signer material over stale/coordinator-provided cache entries.
        m_p2mr_pq_sigs[key] = sig;
    }
    for (const auto& [key, msg] : sigdata.p2mr_csfs_msgs) {
        m_p2mr_csfs_msgs[key] = msg;
    }
    for (const auto& [key, sig] : sigdata.p2mr_csfs_sigs) {
        m_p2mr_csfs_sigs[key] = sig;
    }
}

void PSBTInput::Merge(const PSBTInput& input)
{
    if (!non_witness_utxo && input.non_witness_utxo) non_witness_utxo = input.non_witness_utxo;
    if (witness_utxo.IsNull() && !input.witness_utxo.IsNull()) {
        witness_utxo = input.witness_utxo;
    }

    partial_sigs.insert(input.partial_sigs.begin(), input.partial_sigs.end());
    ripemd160_preimages.insert(input.ripemd160_preimages.begin(), input.ripemd160_preimages.end());
    sha256_preimages.insert(input.sha256_preimages.begin(), input.sha256_preimages.end());
    hash160_preimages.insert(input.hash160_preimages.begin(), input.hash160_preimages.end());
    hash256_preimages.insert(input.hash256_preimages.begin(), input.hash256_preimages.end());
    hd_keypaths.insert(input.hd_keypaths.begin(), input.hd_keypaths.end());
    m_proprietary.insert(input.m_proprietary.begin(), input.m_proprietary.end());
    unknown.insert(input.unknown.begin(), input.unknown.end());
    m_tap_script_sigs.insert(input.m_tap_script_sigs.begin(), input.m_tap_script_sigs.end());
    m_tap_scripts.insert(input.m_tap_scripts.begin(), input.m_tap_scripts.end());
    m_tap_bip32_paths.insert(input.m_tap_bip32_paths.begin(), input.m_tap_bip32_paths.end());
    for (const auto& [leaf_pubkey, sig] : input.m_p2mr_pq_sigs) {
        auto it = m_p2mr_pq_sigs.find(leaf_pubkey);
        if (it == m_p2mr_pq_sigs.end()) {
            m_p2mr_pq_sigs.emplace(leaf_pubkey, sig);
            continue;
        }
        // If an earlier combiner inserted malformed data for this key, allow a well-formed
        // signature from another signer to replace it.
        const bool existing_valid = IsWellFormedP2MRPartialSig(it->second, leaf_pubkey.second.size());
        const bool incoming_valid = IsWellFormedP2MRPartialSig(sig, leaf_pubkey.second.size());
        if (!existing_valid && incoming_valid) {
            it->second = sig;
        }
    }
    m_p2mr_bip32_paths.insert(input.m_p2mr_bip32_paths.begin(), input.m_p2mr_bip32_paths.end());
    m_p2mr_csfs_msgs.insert(input.m_p2mr_csfs_msgs.begin(), input.m_p2mr_csfs_msgs.end());
    m_p2mr_csfs_sigs.insert(input.m_p2mr_csfs_sigs.begin(), input.m_p2mr_csfs_sigs.end());

    if (redeem_script.empty() && !input.redeem_script.empty()) redeem_script = input.redeem_script;
    if (witness_script.empty() && !input.witness_script.empty()) witness_script = input.witness_script;
    if (final_script_sig.empty() && !input.final_script_sig.empty()) final_script_sig = input.final_script_sig;
    if (final_script_witness.IsNull() && !input.final_script_witness.IsNull()) final_script_witness = input.final_script_witness;
    if (m_tap_key_sig.empty() && !input.m_tap_key_sig.empty()) m_tap_key_sig = input.m_tap_key_sig;
    if (m_tap_internal_key.IsNull() && !input.m_tap_internal_key.IsNull()) m_tap_internal_key = input.m_tap_internal_key;
    if (m_tap_merkle_root.IsNull() && !input.m_tap_merkle_root.IsNull()) m_tap_merkle_root = input.m_tap_merkle_root;
    if (!input.m_p2mr_leaf_script.empty() || !input.m_p2mr_control_block.empty()) {
        if (m_p2mr_leaf_script.empty() && m_p2mr_control_block.empty()) {
            m_p2mr_leaf_script = input.m_p2mr_leaf_script;
            m_p2mr_control_block = input.m_p2mr_control_block;
            m_p2mr_leaf_version = input.m_p2mr_leaf_version;
        } else if (m_p2mr_leaf_script != input.m_p2mr_leaf_script ||
                   m_p2mr_control_block != input.m_p2mr_control_block ||
                   m_p2mr_leaf_version != input.m_p2mr_leaf_version) {
            throw std::ios_base::failure("Conflicting selected P2MR leaves");
        }
    }
    if (!input.m_p2mr_merkle_root.IsNull()) {
        if (m_p2mr_merkle_root.IsNull()) {
            m_p2mr_merkle_root = input.m_p2mr_merkle_root;
        } else if (m_p2mr_merkle_root != input.m_p2mr_merkle_root) {
            throw std::ios_base::failure("Conflicting P2MR merkle roots");
        }
    }
}

void PSBTOutput::FillSignatureData(SignatureData& sigdata) const
{
    if (!redeem_script.empty()) {
        sigdata.redeem_script = redeem_script;
    }
    if (!witness_script.empty()) {
        sigdata.witness_script = witness_script;
    }
    for (const auto& key_pair : hd_keypaths) {
        sigdata.misc_pubkeys.emplace(key_pair.first.GetID(), key_pair);
    }
    if (!m_tap_tree.empty() && m_tap_internal_key.IsFullyValid()) {
        TaprootBuilder builder;
        for (const auto& [depth, leaf_ver, script] : m_tap_tree) {
            builder.Add((int)depth, script, (int)leaf_ver, /*track=*/true);
        }
        assert(builder.IsComplete());
        builder.Finalize(m_tap_internal_key);
        TaprootSpendData spenddata = builder.GetSpendData();

        sigdata.tr_spenddata.internal_key = m_tap_internal_key;
        sigdata.tr_spenddata.Merge(spenddata);
    }
    for (const auto& [pubkey, leaf_origin] : m_tap_bip32_paths) {
        sigdata.taproot_misc_pubkeys.emplace(pubkey, leaf_origin);
        sigdata.tap_pubkeys.emplace(Hash160(pubkey), pubkey);
    }
}

void PSBTOutput::FromSignatureData(const SignatureData& sigdata)
{
    if (redeem_script.empty() && !sigdata.redeem_script.empty()) {
        redeem_script = sigdata.redeem_script;
    }
    if (witness_script.empty() && !sigdata.witness_script.empty()) {
        witness_script = sigdata.witness_script;
    }
    for (const auto& entry : sigdata.misc_pubkeys) {
        hd_keypaths.emplace(entry.second);
    }
    if (!sigdata.tr_spenddata.internal_key.IsNull()) {
        m_tap_internal_key = sigdata.tr_spenddata.internal_key;
    }
    if (sigdata.tr_builder.has_value() && sigdata.tr_builder->HasScripts()) {
        m_tap_tree = sigdata.tr_builder->GetTreeTuples();
    }
    for (const auto& [pubkey, leaf_origin] : sigdata.taproot_misc_pubkeys) {
        m_tap_bip32_paths.emplace(pubkey, leaf_origin);
    }
}

bool PSBTOutput::IsNull() const
{
    return redeem_script.empty() && witness_script.empty() && hd_keypaths.empty() &&
           unknown.empty() && m_p2mr_tree.empty() && m_p2mr_bip32_paths.empty();
}

void PSBTOutput::Merge(const PSBTOutput& output)
{
    hd_keypaths.insert(output.hd_keypaths.begin(), output.hd_keypaths.end());
    m_proprietary.insert(output.m_proprietary.begin(), output.m_proprietary.end());
    unknown.insert(output.unknown.begin(), output.unknown.end());
    m_tap_bip32_paths.insert(output.m_tap_bip32_paths.begin(), output.m_tap_bip32_paths.end());
    m_p2mr_bip32_paths.insert(output.m_p2mr_bip32_paths.begin(), output.m_p2mr_bip32_paths.end());

    if (redeem_script.empty() && !output.redeem_script.empty()) redeem_script = output.redeem_script;
    if (witness_script.empty() && !output.witness_script.empty()) witness_script = output.witness_script;
    if (m_tap_internal_key.IsNull() && !output.m_tap_internal_key.IsNull()) m_tap_internal_key = output.m_tap_internal_key;
    if (m_tap_tree.empty() && !output.m_tap_tree.empty()) m_tap_tree = output.m_tap_tree;
    if (m_p2mr_tree.empty() && !output.m_p2mr_tree.empty()) {
        m_p2mr_tree = output.m_p2mr_tree;
    } else if (!m_p2mr_tree.empty() && !output.m_p2mr_tree.empty() && m_p2mr_tree != output.m_p2mr_tree) {
        throw std::ios_base::failure("Conflicting P2MR trees");
    }
}

bool PSBTInputSigned(const PSBTInput& input)
{
    return !input.final_script_sig.empty() || !input.final_script_witness.IsNull();
}

static unsigned int PSBTVerifyFlags(bool slhdsa_fips205)
{
    unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS;
    if (slhdsa_fips205) {
        flags |= SCRIPT_VERIFY_SLHDSA_FIPS205;
    }
    return flags;
}

bool PSBTInputSignedAndVerified(const PartiallySignedTransaction& psbt, unsigned int input_index, const PrecomputedTransactionData* txdata, bool slhdsa_fips205)
{
    CTxOut utxo;
    if (input_index >= psbt.inputs.size()) return false;
    const PSBTInput& input = psbt.inputs[input_index];

    if (input.non_witness_utxo) {
        // If we're taking our information from a non-witness UTXO, verify that it matches the prevout.
        COutPoint prevout = psbt.tx->vin[input_index].prevout;
        if (prevout.n >= input.non_witness_utxo->vout.size()) {
            return false;
        }
        if (input.non_witness_utxo->GetHash() != prevout.hash) {
            return false;
        }
        utxo = input.non_witness_utxo->vout[prevout.n];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
    } else {
        return false;
    }

    const unsigned int verify_flags = PSBTVerifyFlags(slhdsa_fips205);
    if (txdata) {
        return VerifyScript(input.final_script_sig, utxo.scriptPubKey, &input.final_script_witness, verify_flags, MutableTransactionSignatureChecker{&(*psbt.tx), input_index, utxo.nValue, *txdata, MissingDataBehavior::FAIL});
    } else {
        return VerifyScript(input.final_script_sig, utxo.scriptPubKey, &input.final_script_witness, verify_flags, MutableTransactionSignatureChecker{&(*psbt.tx), input_index, utxo.nValue, MissingDataBehavior::FAIL});
    }
}

size_t CountPSBTUnsignedInputs(const PartiallySignedTransaction& psbt) {
    size_t count = 0;
    for (const auto& input : psbt.inputs) {
        if (!PSBTInputSigned(input)) {
            count++;
        }
    }

    return count;
}

void UpdatePSBTOutput(const SigningProvider& provider, PartiallySignedTransaction& psbt, int index)
{
    CMutableTransaction& tx = *Assert(psbt.tx);
    const CTxOut& out = tx.vout.at(index);
    PSBTOutput& psbt_out = psbt.outputs.at(index);

    // Fill a SignatureData with output info
    SignatureData sigdata;
    psbt_out.FillSignatureData(sigdata);

    // Construct a would-be spend of this output, to update sigdata with.
    // Note that ProduceSignature is used to fill in metadata (not actual signatures),
    // so provider does not need to provide any private keys (it can be a HidingSigningProvider).
    MutableTransactionSignatureCreator creator(tx, /*input_idx=*/0, out.nValue, SIGHASH_ALL);
    ProduceSignature(provider, creator, out.scriptPubKey, sigdata);

    // Put redeem_script, witness_script, key paths, into PSBTOutput.
    psbt_out.FromSignatureData(sigdata);
}

PrecomputedTransactionData PrecomputePSBTData(const PartiallySignedTransaction& psbt)
{
    const CMutableTransaction& tx = *psbt.tx;
    bool have_all_spent_outputs = true;
    std::vector<CTxOut> utxos(tx.vin.size());
    for (size_t idx = 0; idx < tx.vin.size(); ++idx) {
        if (!psbt.GetInputUTXO(utxos[idx], idx)) have_all_spent_outputs = false;
    }
    PrecomputedTransactionData txdata;
    if (have_all_spent_outputs) {
        txdata.Init(tx, std::move(utxos), true);
    } else {
        txdata.Init(tx, {}, true);
    }
    return txdata;
}

bool SignPSBTInput(const SigningProvider& provider, PartiallySignedTransaction& psbt, int index, const PrecomputedTransactionData* txdata, int sighash,  SignatureData* out_sigdata, bool finalize, bool slhdsa_fips205, bool htlc_presign, std::optional<PQAlgorithm> preferred_pq_signing_algo)
{
    PSBTInput& input = psbt.inputs.at(index);
    const CMutableTransaction& tx = *psbt.tx;

    if (PSBTInputSignedAndVerified(psbt, index, txdata, slhdsa_fips205)) {
        return true;
    }

    // Fill SignatureData with input info
    SignatureData sigdata;
    input.FillSignatureData(sigdata);
    sigdata.preferred_pq_signing_algo = preferred_pq_signing_algo;

    // Get UTXO
    bool require_witness_sig = false;
    CTxOut utxo;

    if (input.non_witness_utxo) {
        // If we're taking our information from a non-witness UTXO, verify that it matches the prevout.
        COutPoint prevout = tx.vin[index].prevout;
        if (prevout.n >= input.non_witness_utxo->vout.size()) {
            return false;
        }
        if (input.non_witness_utxo->GetHash() != prevout.hash) {
            return false;
        }
        utxo = input.non_witness_utxo->vout[prevout.n];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
        // When we're taking our information from a witness UTXO, we can't verify it is actually data from
        // the output being spent. This is safe in case a witness signature is produced (which includes this
        // information directly in the hash), but not for non-witness signatures. Remember that we require
        // a witness signature in this situation.
        require_witness_sig = true;
    } else {
        return false;
    }

    sigdata.witness = false;
    bool sig_complete;
    if (txdata == nullptr) {
        sig_complete = ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, utxo.scriptPubKey, sigdata);
    } else {
        MutableTransactionSignatureCreator creator(tx, index, utxo.nValue, txdata, sighash);
        creator.SetSlhdsaFips205(slhdsa_fips205);
        // A presigned claim must commit to every output: only SIGHASH_DEFAULT or SIGHASH_ALL.
        creator.SetHtlcPresign(htlc_presign && (sighash == SIGHASH_DEFAULT || sighash == SIGHASH_ALL));
        sig_complete = ProduceSignature(provider, creator, utxo.scriptPubKey, sigdata);
    }
    // Verify that a witness signature was produced in case one was required.
    if (require_witness_sig && !sigdata.witness) return false;

    // If we are not finalizing, set sigdata.complete to false to not set the scriptWitness
    if (!finalize && sigdata.complete) sigdata.complete = false;

    input.FromSignatureData(sigdata);

    // If we have a witness signature, put a witness UTXO.
    if (sigdata.witness) {
        input.witness_utxo = utxo;
        // We can remove the non_witness_utxo if and only if there are no non-segwit or segwit v0
        // inputs in this transaction. Since this requires inspecting the entire transaction, this
        // is something for the caller to deal with (i.e. FillPSBT).
    }

    // Fill in the missing info
    if (out_sigdata) {
        out_sigdata->missing_pubkeys = sigdata.missing_pubkeys;
        out_sigdata->missing_sigs = sigdata.missing_sigs;
        out_sigdata->missing_p2mr_sig = sigdata.missing_p2mr_sig;
        out_sigdata->missing_redeem_script = sigdata.missing_redeem_script;
        out_sigdata->missing_witness_script = sigdata.missing_witness_script;
    }

    return sig_complete;
}

void RemoveUnnecessaryTransactions(PartiallySignedTransaction& psbtx, const int& sighash_type)
{
    // Only drop non_witness_utxos if sighash_type != SIGHASH_ANYONECANPAY
    if ((sighash_type & 0x80) != SIGHASH_ANYONECANPAY) {
        // Figure out if any non_witness_utxos should be dropped
        std::vector<unsigned int> to_drop;
        for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
            const auto& input = psbtx.inputs.at(i);
            int wit_ver;
            std::vector<unsigned char> wit_prog;
            if (input.witness_utxo.IsNull() || !input.witness_utxo.scriptPubKey.IsWitnessProgram(wit_ver, wit_prog)) {
                // There's a non-segwit input or Segwit v0, so we cannot drop any witness_utxos
                to_drop.clear();
                break;
            }
            if (wit_ver == 0) {
                // Segwit v0, so we cannot drop any non_witness_utxos
                to_drop.clear();
                break;
            }
            if (input.non_witness_utxo) {
                to_drop.push_back(i);
            }
        }

        // Drop the non_witness_utxos that we can drop
        for (unsigned int i : to_drop) {
            psbtx.inputs.at(i).non_witness_utxo = nullptr;
        }
    }
}

bool FinalizePSBT(PartiallySignedTransaction& psbtx, bool slhdsa_fips205)
{
    // Finalize input signatures -- in case we have partial signatures that add up to a complete
    //   signature, but have not combined them yet (e.g. because the combiner that created this
    //   PartiallySignedTransaction did not understand them), this will combine them into a final
    //   script.
    bool complete = true;
    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbtx);
    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        complete &= SignPSBTInput(DUMMY_SIGNING_PROVIDER, psbtx, i, &txdata, SIGHASH_ALL, nullptr, true, slhdsa_fips205);
        complete &= PSBTInputSignedAndVerified(psbtx, i, &txdata, slhdsa_fips205);
    }

    return complete;
}

bool FinalizeAndExtractPSBT(PartiallySignedTransaction& psbtx, CMutableTransaction& result, bool slhdsa_fips205)
{
    // It's not safe to extract a PSBT that isn't finalized, and there's no easy way to check
    //   whether a PSBT is finalized without finalizing it, so we just do this.
    if (!FinalizePSBT(psbtx, slhdsa_fips205)) {
        return false;
    }

    result = *psbtx.tx;
    for (unsigned int i = 0; i < result.vin.size(); ++i) {
        result.vin[i].scriptSig = psbtx.inputs[i].final_script_sig;
        result.vin[i].scriptWitness = psbtx.inputs[i].final_script_witness;
    }
    return true;
}

bool CombinePSBTs(PartiallySignedTransaction& out, const std::vector<PartiallySignedTransaction>& psbtxs, const bool slhdsa_fips205)
{
    out = psbtxs[0]; // Copy the first one

    // Merge
    for (auto it = std::next(psbtxs.begin()); it != psbtxs.end(); ++it) {
        if (!out.Merge(*it)) {
            return false;
        }
    }
    CanonicalizeP2MRPartialSigs(out, psbtxs, slhdsa_fips205);
    return true;
}

std::string PSBTRoleName(PSBTRole role) {
    switch (role) {
    case PSBTRole::CREATOR: return "creator";
    case PSBTRole::UPDATER: return "updater";
    case PSBTRole::SIGNER: return "signer";
    case PSBTRole::FINALIZER: return "finalizer";
    case PSBTRole::EXTRACTOR: return "extractor";
        // no default case, so the compiler can warn about missing cases
    }
    assert(false);
}

bool DecodeBase64PSBT(PartiallySignedTransaction& psbt, const std::string& base64_tx, std::string& error)
{
    auto tx_data = DecodeBase64(base64_tx);
    if (!tx_data) {
        error = "invalid base64";
        return false;
    }
    return DecodeRawPSBT(psbt, MakeByteSpan(*tx_data), error);
}

bool DecodeRawPSBT(PartiallySignedTransaction& psbt, Span<const std::byte> tx_data, std::string& error)
{
    DataStream ss_data{tx_data};
    try {
        ss_data >> psbt;
        if (!ss_data.empty()) {
            error = "extra data after PSBT";
            return false;
        }
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
    return true;
}

uint32_t PartiallySignedTransaction::GetVersion() const
{
    if (m_version != std::nullopt) {
        return *m_version;
    }
    return 0;
}

namespace {

CScript PrevoutScript(const PartiallySignedTransaction& psbt, unsigned int index)
{
    const PSBTInput& input = psbt.inputs.at(index);
    if (!input.witness_utxo.IsNull()) return input.witness_utxo.scriptPubKey;
    if (input.non_witness_utxo) {
        const uint32_t n = psbt.tx->vin.at(index).prevout.n;
        if (n < input.non_witness_utxo->vout.size()) return input.non_witness_utxo->vout[n].scriptPubKey;
    }
    return {};
}

bool FillP2MRControlBlock(PSBTInput& input, const CScript& prev_script, const SigningProvider* provider, bilingual_str& error)
{
    if (input.m_p2mr_leaf_script.empty() || !input.m_p2mr_control_block.empty() || !provider) return true;
    int witver{0};
    std::vector<unsigned char> program;
    if (!prev_script.IsWitnessProgram(witver, program) || program.size() != 32) return true;
    P2MRSpendData spend;
    if (!provider->GetP2MRSpendData(WitnessV2P2MR{uint256{program}}, spend)) return true;
    const auto selected = spend.scripts.find(input.m_p2mr_leaf_script);
    if (selected == spend.scripts.end() || selected->second.empty()) {
        error = Untranslated("p2mr_leaf is not a leaf of this output");
        return false;
    }
    input.m_p2mr_control_block = *selected->second.begin();
    input.m_p2mr_leaf_version = P2MR_LEAF_VERSION;
    return true;
}

} // namespace

bool ApplyP2MRLeafSelections(PartiallySignedTransaction& psbt, const std::vector<P2MRLeafSelection>& selections, const SigningProvider* provider, bilingual_str& error)
{
    if (selections.empty()) return true;
    for (const P2MRLeafSelection& choice : selections) {
        if (choice.index.has_value() == !choice.script.empty()) {
            error = Untranslated("p2mr_leaf must be a leaf index or a leaf script, not both");
            return false;
        }
        int found = -1;
        for (unsigned int i = 0; i < psbt.tx->vin.size(); ++i) {
            const COutPoint& prev = psbt.tx->vin[i].prevout;
            if (prev.hash == choice.txid && prev.n == choice.vout) {
                if (found >= 0) {
                    error = Untranslated("p2mr_leaf matches more than one input");
                    return false;
                }
                found = static_cast<int>(i);
            }
        }
        if (found < 0) {
            error = Untranslated("p2mr_leaf does not match an input");
            return false;
        }
        PSBTInput& input = psbt.inputs.at(found);
        if (!input.m_p2mr_pq_sigs.empty()) {
            error = Untranslated("cannot change p2mr leaf after a signature exists");
            return false;
        }
        const CScript prev_script = PrevoutScript(psbt, static_cast<unsigned int>(found));
        input.m_p2mr_control_block.clear();
        if (choice.index.has_value()) {
            if (!provider) {
                error = Untranslated("p2mr_leaf index requires a descriptor that knows the leaves; pass the leaf script hex instead");
                return false;
            }
            if (prev_script.empty()) {
                error = Untranslated("p2mr_leaf index requires the previous output");
                return false;
            }
            int witver{0};
            std::vector<unsigned char> program;
            if (!prev_script.IsWitnessProgram(witver, program) || program.size() != 32) {
                error = Untranslated("p2mr_leaf index requires a P2MR previous output");
                return false;
            }
            P2MRSpendData spend;
            if (!provider->GetP2MRSpendData(WitnessV2P2MR{uint256{program}}, spend) || spend.ordered_leaf_scripts.empty()) {
                error = Untranslated("p2mr_leaf index requires the output descriptor");
                return false;
            }
            if (*choice.index >= spend.ordered_leaf_scripts.size()) {
                error = Untranslated(strprintf("p2mr_leaf index %u is past the last leaf", *choice.index));
                return false;
            }
            input.m_p2mr_leaf_script = spend.ordered_leaf_scripts[*choice.index];
            input.m_p2mr_leaf_version = P2MR_LEAF_VERSION;
            const auto selected = spend.scripts.find(input.m_p2mr_leaf_script);
            if (selected != spend.scripts.end() && !selected->second.empty()) {
                input.m_p2mr_control_block = *selected->second.begin();
            }
        } else {
            input.m_p2mr_leaf_script = choice.script;
            input.m_p2mr_leaf_version = P2MR_LEAF_VERSION;
            if (!FillP2MRControlBlock(input, prev_script, provider, error)) return false;
        }
    }
    return true;
}
