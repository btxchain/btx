// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// RECOVERY_EXIT mined-block end-to-end test: with the fork enabled via regtest overrides, a real
// V2_RECOVERY_EXIT transaction is mined through ConnectBlock and asserted to (a) debit the shielded pool
// by the recovered value, and (b) atomically retire BOTH the revealed commitment and the derived
// canonical nullifier. Uses a DETERMINISTIC note + ML-DSA-44 key so the consensus-pinned frozen membership
// root can be supplied as a regtest override that matches the note the transaction reveals.

#include <addresstype.h>
#include <consensus/amount.h>
#include <coins.h>
#include <crypto/chacha20poly1305.h>
#include <hash.h>
#include <key_io.h>
#include <node/chainstate.h>
#include <node/kernel_notifications.h>
#include <policy/policy.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <shielded/bundle.h>
#include <shielded/merkle_tree.h>
#include <shielded/note.h>
#include <shielded/nullifier.h>
#include <shielded/recovery_exit.h>
#include <shielded/smile2/wallet_bridge.h>
#include <shielded/unshield_velocity.h>
#include <shielded/v2_bundle.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <test/util/logging.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <test/util/shielded_account_registry_test_util.h>
#include <test/util/txmempool.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
// Windows headers may define OPAQUE after v2_types.h has been included.
#pragma push_macro("OPAQUE")
#undef OPAQUE
#endif

using namespace shielded::recovery;

namespace {

constexpr int kSunsetHeight = 101;          // chain is at 100 after TestChain100Setup; recovery mined at 101
constexpr int kRebuildSunsetHeight = 108;   // leaves room for a larger pre-sunset pool-credit block
constexpr int kRebuildFundingCount = 7;     // 7 * 20 BTX keeps a 50 BTX exit below the 50% velocity cap
constexpr CAmount kRecoverValue = 50 * COIN;
constexpr CAmount kRecoverFee = 1000;

uint256 Sha256Of(const std::vector<unsigned char>& b)
{
    HashWriter hw; hw.write(AsBytes(Span<const unsigned char>{b.data(), b.size()})); return hw.GetSHA256();
}

std::vector<unsigned char> ToBytes(const uint256& hash)
{
    return std::vector<unsigned char>(hash.begin(), hash.end());
}

CScript BuildP2MROutput(const uint256& merkle_root)
{
    CScript script;
    script << OP_2 << ToBytes(merkle_root);
    return script;
}

// Deterministic test vectors: same note/key/witness every run, so the frozen root passed as a regtest
// override (fixed before the chain is built) is exactly the root the recovery transaction proves against.
struct ReVectors {
    CPQKey key;
    std::vector<unsigned char> pubkey;
    ShieldedNote note;
    uint256 cm;
    uint256 nullifier;
    uint256 frozen_root;
    shielded::ShieldedMerkleWitness witness;
};

const ReVectors& Vectors()
{
    static const ReVectors v = [] {
        ReVectors r;
        const std::array<unsigned char, 32> seed{{'B','T','X','-','R','E','C','O','V','E','R','Y','-','E','X','I','T',
                                                  '-','E','2','E','-','S','E','E','D','-','v','1','!','!','!'}};
        const bool ok = r.key.MakeDeterministicKey(PQAlgorithm::ML_DSA_44,
                            Span<const unsigned char>{seed.data(), seed.size()});
        assert(ok);
        r.pubkey = r.key.GetPubKey();
        r.note.value = kRecoverValue;
        r.note.recipient_pk_hash = Sha256Of(r.pubkey);
        // Deterministically pick SMILE2-eligible rho/rcm from the fixed seed.
        FastRandomContext rng(uint256{Sha256Of(r.pubkey)});
        for (int i = 0; i < 16; ++i) {
            r.note.rho = rng.rand256();
            r.note.rcm = rng.rand256();
            const auto nf = smile2::wallet::ComputeSmileNullifierFromNote(
                smile2::wallet::SMILE_GLOBAL_SEED, r.note);
            if (nf.has_value() && !nf->IsNull()) { r.nullifier = *nf; break; }
        }
        assert(!r.nullifier.IsNull());
        const auto account = smile2::wallet::BuildCompactPublicAccountFromNote(
            smile2::wallet::SMILE_GLOBAL_SEED,
            r.note);
        assert(account.has_value());
        r.cm = smile2::ComputeCompactPublicAccountHash(*account);
        // Frozen tree: one fixed decoy then the note appended last so Witness() targets the note.
        shielded::ShieldedMerkleTree tree;
        tree.Append(uint256::ONE);
        tree.Append(r.cm);
        r.witness = tree.Witness();
        r.frozen_root = tree.Root();
        return r;
    }();
    return v;
}

// Fork-enabling regtest args. The frozen-root hex is stored in a function-static string so its c_str()
// stays valid for the lifetime of the chain setup.
TestOpts MakeRecoveryOpts()
{
    static const std::string sunset_arg = "-regtestshieldedsunsetheight=" + std::to_string(kSunsetHeight);
    static const std::string credit_arg = "-regtestshieldedpoolcreditdisableheight=" + std::to_string(kSunsetHeight);
    static const std::string activ_arg = "-regtestshieldedrecoveryexitactivationheight=" + std::to_string(kSunsetHeight);
    static const std::string root_arg = "-regtestshieldedrecoveryexitfrozenroot=" + Vectors().frozen_root.GetHex();
    TestOpts opts;
    opts.extra_args = {sunset_arg.c_str(), credit_arg.c_str(), activ_arg.c_str(), root_arg.c_str()};
    return opts;
}

TestOpts MakeRecoveryVelocityOpts()
{
    static const std::string sunset_arg = "-regtestshieldedsunsetheight=" + std::to_string(kSunsetHeight);
    static const std::string credit_arg = "-regtestshieldedpoolcreditdisableheight=" + std::to_string(kSunsetHeight);
    static const std::string activ_arg = "-regtestshieldedrecoveryexitactivationheight=" + std::to_string(kSunsetHeight);
    static const std::string velocity_arg = "-regtestshieldedunshieldvelocityactivationheight=" + std::to_string(kSunsetHeight);
    static const std::string root_arg = "-regtestshieldedrecoveryexitfrozenroot=" + Vectors().frozen_root.GetHex();
    TestOpts opts;
    opts.extra_args = {
        sunset_arg.c_str(),
        credit_arg.c_str(),
        activ_arg.c_str(),
        velocity_arg.c_str(),
        root_arg.c_str()};
    return opts;
}

TestOpts MakeRecoveryRebuildOpts()
{
    static const std::string sunset_arg = "-regtestshieldedsunsetheight=" + std::to_string(kRebuildSunsetHeight);
    static const std::string credit_arg = "-regtestshieldedpoolcreditdisableheight=" + std::to_string(kRebuildSunsetHeight);
    static const std::string activ_arg = "-regtestshieldedrecoveryexitactivationheight=" + std::to_string(kRebuildSunsetHeight);
    static const std::string velocity_arg = "-regtestshieldedunshieldvelocityactivationheight=" + std::to_string(kRebuildSunsetHeight);
    static const std::string root_arg = "-regtestshieldedrecoveryexitfrozenroot=" + Vectors().frozen_root.GetHex();
    TestOpts opts;
    opts.extra_args = {
        sunset_arg.c_str(),
        credit_arg.c_str(),
        activ_arg.c_str(),
        velocity_arg.c_str(),
        root_arg.c_str()};
    return opts;
}

TestOpts MakeRecoveryWriteFaultOpts()
{
    TestOpts opts = MakeRecoveryRebuildOpts();
    opts.coins_db_in_memory = false;
    opts.block_tree_db_in_memory = false;
    return opts;
}

struct RecoveryExitChainSetup : public TestChain100Setup {
    RecoveryExitChainSetup() : TestChain100Setup(ChainType::REGTEST, MakeRecoveryOpts()) {}
};

struct RecoveryExitVelocitySetup : public TestChain100Setup {
    RecoveryExitVelocitySetup() : TestChain100Setup(ChainType::REGTEST, MakeRecoveryVelocityOpts()) {}
};

struct RecoveryExitRebuildSetup : public TestChain100Setup {
    RecoveryExitRebuildSetup() : TestChain100Setup(ChainType::REGTEST, MakeRecoveryRebuildOpts()) {}
};

struct RecoveryExitWriteFaultSetup : public TestChain100Setup {
    RecoveryExitWriteFaultSetup() : TestChain100Setup(ChainType::REGTEST, MakeRecoveryWriteFaultOpts()) {}

    void ExerciseWriteFailure(ShieldedTransitionWriteSeam seam);
};

CScript RecoveryExitDefaultScript()
{
    return CScript() << OP_TRUE;
}

// Build a fully-valid V2_RECOVERY_EXIT transaction (empty vin; one transparent output = value - fee).
CMutableTransaction BuildRecoveryExitTx(CAmount fee = kRecoverFee,
                                        CScript script_pub_key = RecoveryExitDefaultScript())
{
    using namespace shielded::v2;
    const ReVectors& v = Vectors();
    BOOST_REQUIRE_GT(v.note.value, fee);

    RecoveryExitPayload payload;
    payload.value = v.note.value;
    payload.note_commitment = v.cm;
    payload.recipient_pk_hash = v.note.recipient_pk_hash;
    payload.rho = v.note.rho;
    payload.rcm = v.note.rcm;
    payload.spend_pubkey = v.pubkey;
    { DataStream ws; ws << v.witness; const auto sp = MakeUCharSpan(ws); payload.membership_proof.assign(sp.begin(), sp.end()); }

    CMutableTransaction mtx;
    mtx.vout.emplace_back(v.note.value - fee, script_pub_key);

    const uint256 tx_binding = ComputeRecoveryExitTransparentBinding(Span<const CTxOut>{mtx.vout});
    const uint256 binding = ComputeRecoveryExitBindingHash(v.cm, v.nullifier, payload.value, tx_binding);
    BOOST_REQUIRE(v.key.Sign(binding, payload.ownership_sig));

    TransactionBundle bundle;
    bundle.header.family_id = TransactionFamily::V2_RECOVERY_EXIT;
    bundle.header.proof_envelope.proof_kind = ProofKind::NONE;
    bundle.header.proof_envelope.settlement_binding_kind = SettlementBindingKind::NONE;
    bundle.header.proof_envelope.statement_digest = uint256::ZERO;
    bundle.header.payload_digest = ComputeRecoveryExitPayloadDigest(payload);
    bundle.payload = payload;
    mtx.shielded_bundle.v2_bundle = bundle;
    return mtx;
}

CMutableTransaction BuildRecoveryExitTxForTemplatePolicyIndex(uint32_t index,
                                                             CAmount fee = kRecoverFee,
                                                             CScript script_pub_key = RecoveryExitDefaultScript())
{
    using namespace shielded::v2;
    const ReVectors& v = Vectors();
    BOOST_REQUIRE_GT(v.note.value, fee);

    ShieldedNote note;
    note.value = kRecoverValue;
    note.recipient_pk_hash = Sha256Of(v.pubkey);
    {
        HashWriter seed_writer;
        seed_writer << std::string{"BTX_RECOVERY_EXIT_TEMPLATE_POLICY_TEST"};
        seed_writer << index;
        FastRandomContext rng(seed_writer.GetSHA256());
        for (int attempt = 0; attempt < 128; ++attempt) {
            note.rho = rng.rand256();
            note.rcm = rng.rand256();
            const auto nf = smile2::wallet::ComputeSmileNullifierFromNote(
                smile2::wallet::SMILE_GLOBAL_SEED, note);
            const auto account = smile2::wallet::BuildCompactPublicAccountFromNote(
                smile2::wallet::SMILE_GLOBAL_SEED, note);
            if (nf.has_value() && !nf->IsNull() && account.has_value()) break;
        }
    }
    const auto account = smile2::wallet::BuildCompactPublicAccountFromNote(
        smile2::wallet::SMILE_GLOBAL_SEED, note);
    BOOST_REQUIRE(account.has_value());
    const uint256 cm = smile2::ComputeCompactPublicAccountHash(*account);
    const auto nf = smile2::wallet::ComputeSmileNullifierFromNote(
        smile2::wallet::SMILE_GLOBAL_SEED, note);
    BOOST_REQUIRE(nf.has_value());
    BOOST_REQUIRE(!nf->IsNull());

    RecoveryExitPayload payload;
    payload.value = note.value;
    payload.note_commitment = cm;
    payload.recipient_pk_hash = note.recipient_pk_hash;
    payload.rho = note.rho;
    payload.rcm = note.rcm;
    payload.spend_pubkey = v.pubkey;
    { DataStream ws; ws << v.witness; const auto sp = MakeUCharSpan(ws); payload.membership_proof.assign(sp.begin(), sp.end()); }

    CMutableTransaction mtx;
    mtx.vout.emplace_back(note.value - fee, script_pub_key);

    const uint256 tx_binding = ComputeRecoveryExitTransparentBinding(Span<const CTxOut>{mtx.vout});
    const uint256 binding = ComputeRecoveryExitBindingHash(cm, *nf, payload.value, tx_binding);
    BOOST_REQUIRE(v.key.Sign(binding, payload.ownership_sig));

    TransactionBundle bundle;
    bundle.header.family_id = TransactionFamily::V2_RECOVERY_EXIT;
    bundle.header.proof_envelope.proof_kind = ProofKind::NONE;
    bundle.header.proof_envelope.settlement_binding_kind = SettlementBindingKind::NONE;
    bundle.header.proof_envelope.statement_digest = uint256::ZERO;
    bundle.header.payload_digest = ComputeRecoveryExitPayloadDigest(payload);
    bundle.payload = payload;
    mtx.shielded_bundle.v2_bundle = bundle;
    return mtx;
}

uint256 DeterministicTemplateHash(std::string tag, uint32_t index, uint32_t sub_index = 0)
{
    HashWriter writer;
    writer << tag << index << sub_index;
    return writer.GetSHA256();
}

CMutableTransaction BuildV2SendExitTxForTemplatePolicyIndex(uint32_t index,
                                                            uint32_t spend_count,
                                                            CAmount fee,
                                                            CScript script_pub_key = RecoveryExitDefaultScript())
{
    using namespace shielded::v2;
    const ReVectors& v = Vectors();
    BOOST_REQUIRE_GT(spend_count, 1U);

    std::vector<SpendDescription> spends;
    spends.reserve(spend_count);
    std::vector<shielded::registry::ShieldedAccountLeaf> account_leaves;
    account_leaves.reserve(spend_count);

    for (uint32_t spend_index = 0; spend_index < spend_count; ++spend_index) {
        ShieldedNote note;
        note.value = kRecoverValue;
        note.recipient_pk_hash = Sha256Of(v.pubkey);

        FastRandomContext rng{
            DeterministicTemplateHash("BTX_V2_SEND_EXIT_TEMPLATE_POLICY_TEST", index, spend_index)};
        std::optional<uint256> nullifier;
        std::optional<smile2::CompactPublicAccount> account;
        for (int attempt = 0; attempt < 128; ++attempt) {
            note.rho = rng.rand256();
            note.rcm = rng.rand256();
            nullifier = smile2::wallet::ComputeSmileNullifierFromNote(
                smile2::wallet::SMILE_GLOBAL_SEED, note);
            account = smile2::wallet::BuildCompactPublicAccountFromNote(
                smile2::wallet::SMILE_GLOBAL_SEED, note);
            if (nullifier.has_value() && !nullifier->IsNull() && account.has_value()) break;
        }
        BOOST_REQUIRE(nullifier.has_value());
        BOOST_REQUIRE(!nullifier->IsNull());
        BOOST_REQUIRE(account.has_value());

        const uint256 note_commitment = smile2::ComputeCompactPublicAccountHash(*account);
        const auto account_leaf = test::shielded::BuildDirectAccountLeaf(note_commitment, *account);
        BOOST_REQUIRE(account_leaf.has_value());
        account_leaves.push_back(*account_leaf);

        SpendDescription spend;
        spend.nullifier = *nullifier;
        spend.merkle_anchor = DeterministicTemplateHash("BTX_V2_SEND_EXIT_SPEND_ANCHOR", index);
        spend.note_commitment = note_commitment;
        spend.value_commitment = smile2::ComputeSmileOutputCoinHash(account->public_coin);
        spends.push_back(spend);
    }

    shielded::registry::ShieldedAccountRegistryState registry;
    BOOST_REQUIRE(registry.Append(Span<const shielded::registry::ShieldedAccountLeaf>{
        account_leaves.data(), account_leaves.size()}));
    for (uint32_t spend_index = 0; spend_index < spend_count; ++spend_index) {
        auto witness = registry.BuildSpendWitness(spend_index);
        BOOST_REQUIRE(witness.has_value());
        spends[spend_index].account_leaf_commitment = witness->account_leaf_commitment;
        spends[spend_index].account_registry_proof = std::move(*witness);
    }

    const CAmount exit_value = static_cast<CAmount>(spend_count) * kRecoverValue;
    BOOST_REQUIRE_GT(exit_value, fee);

    SendPayload payload;
    payload.spend_anchor = spends.front().merkle_anchor;
    payload.account_registry_anchor = registry.Root();
    payload.output_encoding = SendOutputEncoding::SMILE_COMPACT_POSTFORK_UNSHIELD;
    payload.output_note_class = NoteClass::USER;
    payload.output_scan_domain = ScanDomain::OPAQUE;
    payload.spends = std::move(spends);
    payload.value_balance = exit_value;
    payload.fee = fee;
    BOOST_REQUIRE(payload.IsValid());

    CMutableTransaction mtx;
    mtx.vout.emplace_back(exit_value - fee, script_pub_key);

    TransactionBundle bundle;
    bundle.header.family_id = TransactionFamily::V2_SEND;
    bundle.header.proof_envelope.proof_kind = ProofKind::DIRECT_SMILE;
    bundle.header.proof_envelope.membership_proof_kind = ProofComponentKind::SMILE_MEMBERSHIP;
    bundle.header.proof_envelope.amount_proof_kind = ProofComponentKind::SMILE_BALANCE;
    bundle.header.proof_envelope.balance_proof_kind = ProofComponentKind::SMILE_BALANCE;
    bundle.header.proof_envelope.settlement_binding_kind = SettlementBindingKind::NONE;
    bundle.header.proof_envelope.statement_digest =
        DeterministicTemplateHash("BTX_V2_SEND_EXIT_STATEMENT", index);
    bundle.payload = payload;
    bundle.header.payload_digest = ComputeSendPayloadDigest(payload);
    bundle.proof_payload = {0x01};
    mtx.shielded_bundle.v2_bundle = bundle;
    BOOST_REQUIRE(bundle.IsValid());
    return mtx;
}

void AddRecoveryExitToMempool(CTxMemPool& pool, const CTransactionRef& tx, CAmount fee = kRecoverFee)
{
    TestMemPoolEntryHelper entry;
    AddToMempool(pool, entry.Fee(fee).Height(kSunsetHeight).FromTx(tx));
}

void AddV2SendExitToMempool(CTxMemPool& pool, const CTransactionRef& tx, CAmount fee)
{
    TestMemPoolEntryHelper entry;
    AddToMempool(pool, entry.Fee(fee).Height(kSunsetHeight).FromTx(tx));
}

bool IsRecoveryExitTx(const CTransaction& tx)
{
    if (!tx.HasShieldedBundle()) return false;
    const auto family = tx.GetShieldedBundle().GetTransactionFamily();
    return family.has_value() && *family == shielded::v2::TransactionFamily::V2_RECOVERY_EXIT;
}

bool IsV2SendTx(const CTransaction& tx)
{
    if (!tx.HasShieldedBundle()) return false;
    const auto family = tx.GetShieldedBundle().GetTransactionFamily();
    return family.has_value() && *family == shielded::v2::TransactionFamily::V2_SEND;
}

void AddTransparentSpendToMempool(CTxMemPool& pool, const CTransactionRef& tx, CAmount fee)
{
    TestMemPoolEntryHelper entry;
    AddToMempool(pool, entry.Fee(fee).Height(kSunsetHeight).SpendsCoinbase(true).FromTx(tx));
}

CMutableTransaction BuildLegacyShieldOnlyTx(TestChain100Setup& setup,
                                            const std::vector<CTransactionRef>& funding_txs,
                                            CAmount fee)
{
    BOOST_REQUIRE(!funding_txs.empty());

    CMutableTransaction tx;
    CAmount total_in{0};
    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(setup.coinbaseKey));
    std::map<COutPoint, Coin> input_coins;

    for (const auto& funding_tx : funding_txs) {
        BOOST_REQUIRE(funding_tx);
        BOOST_REQUIRE_GT(funding_tx->vout.size(), 0U);
        const COutPoint prevout{funding_tx->GetHash(), 0};
        tx.vin.emplace_back(prevout);
        total_in += funding_tx->vout[0].nValue;
        input_coins.emplace(prevout, Coin{funding_tx->vout[0], /*nHeight=*/0, /*fCoinBase=*/true});
    }
    BOOST_REQUIRE_GT(total_in, fee);

    CShieldedOutput output;
    output.note_commitment = GetRandHash();
    output.merkle_anchor = WITH_LOCK(cs_main, return setup.m_node.chainman->GetShieldedMerkleTree().Root());
    output.encrypted_note.aead_ciphertext.assign(AEADChaCha20Poly1305::EXPANSION, 0x00);
    tx.shielded_bundle.shielded_outputs.push_back(output);
    tx.shielded_bundle.value_balance = -(total_in - fee);

    std::map<int, bilingual_str> input_errors;
    BOOST_REQUIRE(SignTransaction(tx, &keystore, input_coins, SIGHASH_ALL, input_errors));
    return tx;
}

void RecoveryExitWriteFaultSetup::ExerciseWriteFailure(
    ShieldedTransitionWriteSeam seam)
{
    const ReVectors& vectors = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    while (WITH_LOCK(cs_main, return chainman.ActiveChain().Height()) <
           kRebuildSunsetHeight - 2) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE,
                              /*chainstate=*/nullptr,
                              /*use_mempool=*/false);
    }

    std::vector<CTransactionRef> funding_txs;
    funding_txs.reserve(kRebuildFundingCount);
    for (int i = 0; i < kRebuildFundingCount; ++i) {
        funding_txs.push_back(m_coinbase_txns.at(i));
    }
    const CMutableTransaction shield_tx =
        BuildLegacyShieldOnlyTx(*this, funding_txs, kRecoverFee);
    CreateAndProcessBlock({shield_tx}, CScript() << OP_TRUE,
                          /*chainstate=*/nullptr,
                          /*use_mempool=*/false);

    const CMutableTransaction recovery_tx = BuildRecoveryExitTx();
    const CBlock recovery_block =
        CreateBlock({recovery_tx}, CScript() << OP_TRUE,
                    chainman.ActiveChainstate(), /*use_mempool=*/false);
    const uint256 target_hash = recovery_block.GetHash();
    CBlockIndex* target_index{nullptr};
    {
        LOCK(cs_main);
        BlockValidationState accept_state;
        bool new_block{false};
        BOOST_REQUIRE(chainman.AcceptBlock(
            std::make_shared<const CBlock>(recovery_block), accept_state,
            &target_index, /*fRequested=*/true, /*dbp=*/nullptr, &new_block,
            /*min_pow_checked=*/true));
        BOOST_REQUIRE(accept_state.IsValid());
        BOOST_REQUIRE(new_block);
        BOOST_REQUIRE(target_index != nullptr);
        for (Chainstate* cs : chainman.GetAll()) cs->ForceFlushStateToDisk();
    }

    bool injected{false};
    {
        LOCK(cs_main);
        chainman.SetShieldedTransitionWriteFaultHookForTest(
            [&](ShieldedTransitionWriteSeam current) {
                if (!injected && current == seam) {
                    injected = true;
                    return true;
                }
                return false;
            });
    }
    Assert(m_node.notifications)->m_shutdown_on_fatal_error = false;
    BlockValidationState activation_state;
    BOOST_CHECK(!chainman.ActiveChainstate().ActivateBestChain(
        activation_state, std::make_shared<const CBlock>(recovery_block)));
    BOOST_REQUIRE(injected);
    BOOST_CHECK(activation_state.IsError());
    {
        LOCK(cs_main);
        chainman.SetShieldedTransitionWriteFaultHookForTest({});
        BOOST_CHECK_EQUAL(target_index->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK(chainman.ReadShieldedMutationMarker().has_value());
    }

    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    const fs::path datadir = chainman.m_options.datadir;
    {
        LOCK(cs_main);
        chainman.ResetChainstates();
        m_node.chainman.reset();
        m_node.notifications = std::make_unique<node::KernelNotifications>(
            Assert(m_node.shutdown_request), m_node.exit_status,
            *Assert(m_node.warnings));
        const ChainstateManager::Options chainman_opts{
            .chainparams = ::Params(),
            .datadir = datadir,
            .shielded_startup_audit = false,
            .fast_shielded_startup = true,
            .notifications = *m_node.notifications,
            .signals = m_node.validation_signals.get(),
        };
        const node::BlockManager::Options blockman_opts{
            .chainparams = chainman_opts.chainparams,
            .blocks_dir = m_args.GetBlocksDirPath(),
            .notifications = chainman_opts.notifications,
            .block_tree_db_params = DBParams{
                .path = datadir / "blocks" / "index",
                .cache_bytes = m_kernel_cache_sizes.block_tree_db,
                .memory_only = m_block_tree_db_in_memory,
            },
        };
        m_node.chainman = std::make_unique<ChainstateManager>(
            *Assert(m_node.shutdown_signal), chainman_opts, blockman_opts);
    }
    ChainstateManager& restarted = *Assert(m_node.chainman);
    LoadVerifyActivateChainstate();
    {
        LOCK(cs_main);
        BOOST_REQUIRE(restarted.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(restarted.ActiveTip() != nullptr);
        BOOST_CHECK_EQUAL(restarted.ActiveTip()->GetBlockHash(), target_hash);
        CBlockIndex* restarted_target =
            restarted.m_blockman.LookupBlockIndex(target_hash);
        BOOST_REQUIRE(restarted_target != nullptr);
        BOOST_CHECK_EQUAL(restarted_target->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK(restarted.IsShieldedNullifierSpent(vectors.nullifier));
        BOOST_CHECK(restarted.IsShieldedRecoveryExitCommitmentRetired(vectors.cm));
        BOOST_CHECK(!restarted.ReadShieldedMutationMarker().has_value());
    }
}

} // namespace

BOOST_AUTO_TEST_SUITE(recovery_exit_chain_tests)

BOOST_AUTO_TEST_CASE(recovery_exit_charges_policy_verify_units)
{
    CTransaction tx{BuildRecoveryExitTx()};

    BOOST_CHECK_GT(GetShieldedPolicyWeight(tx), GetTransactionWeight(tx));
    BOOST_CHECK_GE(GetShieldedRelayVirtualSize(tx), 1'600'000);
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_nullifier_write_failure_is_fatal_and_restart_safe,
                        RecoveryExitWriteFaultSetup)
{
    ExerciseWriteFailure(ShieldedTransitionWriteSeam::NULLIFIERS);
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_commitment_write_failure_is_fatal_and_restart_safe,
                        RecoveryExitWriteFaultSetup)
{
    ExerciseWriteFailure(ShieldedTransitionWriteSeam::RECOVERY_EXITS);
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_short_fork_redo_preserves_shared_retirements,
                        RecoveryExitWriteFaultSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    while (WITH_LOCK(cs_main, return chainman.ActiveChain().Height()) <
           kRebuildSunsetHeight - 1) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE,
                              /*chainstate=*/nullptr,
                              /*use_mempool=*/false);
    }
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(2 * v.note.value));
    }

    const CMutableTransaction recovery_tx = BuildRecoveryExitTx();
    const CBlock old_block =
        CreateAndProcessBlock({recovery_tx}, CScript() << OP_TRUE,
                              /*chainstate=*/nullptr,
                              /*use_mempool=*/false);

    shielded::ShieldedMerkleTree old_tree;
    std::vector<uint256> old_anchor_roots;
    uint256 old_tip_hash;
    int32_t old_tip_height{-1};
    CAmount old_balance{0};
    std::optional<uint256> old_digest;
    std::optional<shielded::registry::ShieldedAccountRegistryPersistedSnapshot>
        old_registry;
    std::vector<uint256> old_registry_roots;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.ActiveTip() != nullptr);
        BOOST_REQUIRE_EQUAL(chainman.ActiveTip()->GetBlockHash(),
                            old_block.GetHash());
        BOOST_REQUIRE(chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_REQUIRE(chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
        BOOST_REQUIRE(chainman.ReadPersistedShieldedState(
            old_tree, old_anchor_roots, old_tip_hash, old_tip_height,
            old_balance, old_digest, old_registry, &old_registry_roots));
    }

    CBlockIndex* old_index = WITH_LOCK(
        cs_main, return chainman.m_blockman.LookupBlockIndex(old_block.GetHash()));
    BOOST_REQUIRE(old_index != nullptr);
    BlockValidationState invalidate_state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        invalidate_state, old_index));
    BOOST_REQUIRE(invalidate_state.IsValid());

    const CMutableTransaction alternate_recovery_tx =
        BuildRecoveryExitTx(kRecoverFee + 1);
    const CBlock alternate_block =
        CreateAndProcessBlock({alternate_recovery_tx}, CScript() << OP_TRUE,
                              /*chainstate=*/nullptr,
                              /*use_mempool=*/false);
    BOOST_REQUIRE_NE(alternate_block.GetHash(), old_tip_hash);

    const fs::path datadir = chainman.m_options.datadir;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.ActiveTip() != nullptr);
        BOOST_REQUIRE_EQUAL(chainman.ActiveTip()->GetBlockHash(),
                            alternate_block.GetHash());
        BOOST_REQUIRE(chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_REQUIRE(chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
        for (Chainstate* cs : chainman.GetAll()) cs->ForceFlushStateToDisk();
        BOOST_REQUIRE(chainman.WritePersistedShieldedState(
            old_tree, old_anchor_roots, old_tip_hash, old_tip_height,
            old_balance, old_digest, old_registry, old_registry_roots));
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    {
        LOCK(cs_main);
        chainman.ResetChainstates();
        old_tree = shielded::ShieldedMerkleTree{
            shielded::ShieldedMerkleTree::IndexStorageMode::MEMORY_ONLY};
        m_node.chainman.reset();
        m_node.notifications = std::make_unique<node::KernelNotifications>(
            Assert(m_node.shutdown_request), m_node.exit_status,
            *Assert(m_node.warnings));
        const ChainstateManager::Options chainman_opts{
            .chainparams = ::Params(),
            .datadir = datadir,
            .shielded_startup_audit = false,
            .fast_shielded_startup = true,
            .notifications = *m_node.notifications,
            .signals = m_node.validation_signals.get(),
        };
        const node::BlockManager::Options blockman_opts{
            .chainparams = chainman_opts.chainparams,
            .blocks_dir = m_args.GetBlocksDirPath(),
            .notifications = chainman_opts.notifications,
            .block_tree_db_params = DBParams{
                .path = datadir / "blocks" / "index",
                .cache_bytes = m_kernel_cache_sizes.block_tree_db,
                .memory_only = m_block_tree_db_in_memory,
            },
        };
        m_node.chainman = std::make_unique<ChainstateManager>(
            *Assert(m_node.shutdown_signal), chainman_opts, blockman_opts);
    }
    ChainstateManager& restarted = *Assert(m_node.chainman);
    LoadVerifyActivateChainstate();
    {
        LOCK(cs_main);
        BOOST_REQUIRE(restarted.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(restarted.ActiveTip() != nullptr);
        BOOST_CHECK_EQUAL(restarted.ActiveTip()->GetBlockHash(),
                          alternate_block.GetHash());
        BOOST_CHECK(restarted.IsShieldedNullifierSpent(v.nullifier));
        BOOST_CHECK(restarted.IsShieldedRecoveryExitCommitmentRetired(v.cm));
        BOOST_CHECK(!restarted.ReadShieldedMutationMarker().has_value());
    }
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_mined_block_debits_pool_and_retires_identifiers, RecoveryExitChainSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);

    // Seed the frozen pool with twice the recovered value, so the debit leaves a positive remainder.
    const CAmount initial_pool = 2 * v.note.value;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(initial_pool));
        BOOST_CHECK(!chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_CHECK(!chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
    }

    // Mine a block (height 101 == sunset + recovery activation) containing the recovery transaction.
    const CMutableTransaction rtx = BuildRecoveryExitTx();
    CreateAndProcessBlock({rtx}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);

    LOCK(cs_main);
    // The block connected and advanced the tip past the activation height.
    BOOST_CHECK_GE(chainman.ActiveChain().Height(), kSunsetHeight);
    // The pool was debited by exactly the recovered value.
    BOOST_CHECK_EQUAL(chainman.GetShieldedPoolBalance(), initial_pool - v.note.value);
    // BOTH identifiers retired: the nullifier (shared set) and the commitment (spent-commitment set).
    BOOST_CHECK(chainman.IsShieldedNullifierSpent(v.nullifier));
    BOOST_CHECK(chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_disconnect_unwinds_retired_identifiers, RecoveryExitChainSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);

    const CAmount initial_pool = 2 * v.note.value;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(initial_pool));
        BOOST_REQUIRE(!chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_REQUIRE(!chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
    }

    const CMutableTransaction rtx = BuildRecoveryExitTx();
    const CBlock recovery_block = CreateAndProcessBlock({rtx},
                                                        CScript() << OP_TRUE,
                                                        /*chainstate=*/nullptr,
                                                        /*use_mempool=*/false);

    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), kSunsetHeight);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Tip()->GetBlockHash(), recovery_block.GetHash());
        BOOST_REQUIRE_EQUAL(chainman.GetShieldedPoolBalance(), initial_pool - v.note.value);
        BOOST_REQUIRE(chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_REQUIRE(chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
    }

    BlockValidationState invalidate_state;
    CBlockIndex* recovery_index = WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(recovery_block.GetHash()));
    BOOST_REQUIRE(recovery_index != nullptr);
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(invalidate_state, recovery_index));
    BOOST_REQUIRE(invalidate_state.IsValid());

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), kSunsetHeight - 1);
    BOOST_CHECK_EQUAL(chainman.GetShieldedPoolBalance(), initial_pool);
    BOOST_CHECK(!chainman.IsShieldedNullifierSpent(v.nullifier));
    BOOST_CHECK(!chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_rebuild_preserves_retired_identifiers, RecoveryExitRebuildSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);

    // Advance so coinbases at heights 1..kRebuildFundingCount are mature in the shield-in block.
    while (WITH_LOCK(cs_main, return chainman.ActiveChain().Height()) < kRebuildSunsetHeight - 2) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);
    }
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveChain().Height()), kRebuildSunsetHeight - 2);

    std::vector<CTransactionRef> funding_txs;
    funding_txs.reserve(kRebuildFundingCount);
    for (int i = 0; i < kRebuildFundingCount; ++i) {
        funding_txs.push_back(m_coinbase_txns.at(i));
    }
    CAmount seeded_pool{0};
    for (const auto& funding_tx : funding_txs) {
        seeded_pool += funding_tx->vout[0].nValue;
    }
    seeded_pool -= kRecoverFee;
    BOOST_REQUIRE_GT(seeded_pool, v.note.value);

    const CMutableTransaction shield_tx = BuildLegacyShieldOnlyTx(*this, funding_txs, kRecoverFee);
    CreateAndProcessBlock({shield_tx}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveChain().Height()), kRebuildSunsetHeight - 1);
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainman.GetShieldedPoolBalance()), seeded_pool);

    const CMutableTransaction rtx = BuildRecoveryExitTx();
    CreateAndProcessBlock({rtx}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);

    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), kRebuildSunsetHeight);
        BOOST_CHECK_EQUAL(chainman.GetShieldedPoolBalance(), seeded_pool - v.note.value);
        BOOST_REQUIRE(chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_REQUIRE(chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
        BOOST_CHECK_EQUAL(chainman.GetShieldedUnshieldVelocityWindowTotal(
                              chainman.ActiveChain().Height(),
                              chainman.GetConsensus().nShieldedUnshieldVelocityWindowBlocks),
                          v.note.value);

        BOOST_REQUIRE(chainman.RebuildShieldedStateFromActiveChain());
        BOOST_CHECK_EQUAL(chainman.GetShieldedPoolBalance(), seeded_pool - v.note.value);
        BOOST_CHECK(chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_CHECK(chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
        BOOST_CHECK_EQUAL(chainman.GetShieldedUnshieldVelocityWindowTotal(
                              chainman.ActiveChain().Height(),
                              chainman.GetConsensus().nShieldedUnshieldVelocityWindowBlocks),
                          v.note.value);
    }
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_velocity_cap_skips_a_block_without_a_shielded_bundle, RecoveryExitRebuildSetup)
{
    // Mainnet 126,979 is a coinbase-only block. Its trailing window already held
    // more than half of the pool left by earlier exits. Through v0.33.2 the cap
    // was checked only on a block with a shielded bundle, and that block was
    // accepted, so a sync from genesis has to accept the same shape.
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const Consensus::Params& consensus = chainman.GetConsensus();

    while (WITH_LOCK(cs_main, return chainman.ActiveChain().Height()) < kRebuildSunsetHeight - 2) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);
    }
    std::vector<CTransactionRef> funding_txs;
    CAmount seeded_pool{-kRecoverFee};
    for (int i = 0; i < kRebuildFundingCount; ++i) {
        funding_txs.push_back(m_coinbase_txns.at(i));
        seeded_pool += funding_txs.back()->vout[0].nValue;
    }
    CreateAndProcessBlock({BuildLegacyShieldOnlyTx(*this, funding_txs, kRecoverFee)}, CScript() << OP_TRUE,
                          /*chainstate=*/nullptr, /*use_mempool=*/false);
    CreateAndProcessBlock({BuildRecoveryExitTx()}, CScript() << OP_TRUE,
                          /*chainstate=*/nullptr, /*use_mempool=*/false);
    const CAmount pool_after_exit{seeded_pool - v.note.value};
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), kRebuildSunsetHeight);
        BOOST_REQUIRE_EQUAL(chainman.GetShieldedPoolBalance(), pool_after_exit);
        BOOST_REQUIRE(consensus.IsShieldedUnshieldVelocityCapActive(kRebuildSunsetHeight + 1));
        BOOST_REQUIRE_EQUAL(consensus.ShieldedUnshieldVelocityMinCapForHeight(kRebuildSunsetHeight + 1), 0);
        BOOST_REQUIRE_GT(v.note.value, ShieldedUnshieldVelocity::WindowCap(
                                           pool_after_exit, consensus.nShieldedUnshieldVelocityCapBps));
    }

    CreateAndProcessBlock({}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);

    LOCK(cs_main);
    BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), kRebuildSunsetHeight + 1);
    BOOST_CHECK_EQUAL(chainman.GetShieldedPoolBalance(), pool_after_exit);
    BOOST_CHECK_EQUAL(chainman.GetShieldedUnshieldVelocityWindowTotal(
                          chainman.ActiveChain().Height(), consensus.nShieldedUnshieldVelocityWindowBlocks),
                      v.note.value);
    ShieldedUnshieldVelocity persisted;
    BOOST_REQUIRE(chainman.ReadShieldedUnshieldVelocity(persisted));
    BOOST_CHECK_EQUAL(persisted.Size(), size_t{2});
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_velocity_cap_still_rejects_an_exit_above_the_cap, RecoveryExitRebuildSetup)
{
    // The cap still applies to a block with a shielded bundle.
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const Consensus::Params& consensus = chainman.GetConsensus();
    constexpr int kSmallFundingCount{3};

    while (WITH_LOCK(cs_main, return chainman.ActiveChain().Height()) < kRebuildSunsetHeight - 2) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);
    }
    std::vector<CTransactionRef> funding_txs;
    CAmount seeded_pool{-kRecoverFee};
    for (int i = 0; i < kSmallFundingCount; ++i) {
        funding_txs.push_back(m_coinbase_txns.at(i));
        seeded_pool += funding_txs.back()->vout[0].nValue;
    }
    CreateAndProcessBlock({BuildLegacyShieldOnlyTx(*this, funding_txs, kRecoverFee)}, CScript() << OP_TRUE,
                          /*chainstate=*/nullptr, /*use_mempool=*/false);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.GetShieldedPoolBalance()), seeded_pool);
    BOOST_REQUIRE_GT(seeded_pool, v.note.value);
    BOOST_REQUIRE_GT(v.note.value, ShieldedUnshieldVelocity::WindowCap(seeded_pool,
                                                                       consensus.nShieldedUnshieldVelocityCapBps));

    {
        ASSERT_DEBUG_LOG("shielded-unshield-velocity-exceeded");
        // ConnectBlock rejects the exit. TestBlockValidity does not run this
        // check, and ProcessNewBlock can report the rejected block without
        // throwing, so the tip and the pool are the proof.
        try {
            CreateAndProcessBlock({BuildRecoveryExitTx()}, CScript() << OP_TRUE,
                                  /*chainstate=*/nullptr, /*use_mempool=*/false);
        } catch (const std::runtime_error&) {
        }
    }
    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), kRebuildSunsetHeight - 1);
    BOOST_CHECK_EQUAL(chainman.GetShieldedPoolBalance(), seeded_pool);
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_disconnect_rebuild_fallback_unwinds_retired_identifiers, RecoveryExitRebuildSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);

    // Build a non-empty shielded tree before the recovery-exit block. Dropping
    // its commitment index below forces DisconnectBlock away from fast truncate
    // and into the full shielded-state rebuild fallback.
    while (WITH_LOCK(cs_main, return chainman.ActiveChain().Height()) < kRebuildSunsetHeight - 2) {
        CreateAndProcessBlock({}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);
    }

    std::vector<CTransactionRef> funding_txs;
    funding_txs.reserve(kRebuildFundingCount);
    for (int i = 0; i < kRebuildFundingCount; ++i) {
        funding_txs.push_back(m_coinbase_txns.at(i));
    }
    CAmount seeded_pool{0};
    for (const auto& funding_tx : funding_txs) {
        seeded_pool += funding_tx->vout[0].nValue;
    }
    seeded_pool -= kRecoverFee;
    BOOST_REQUIRE_GT(seeded_pool, v.note.value);

    const CMutableTransaction shield_tx = BuildLegacyShieldOnlyTx(*this, funding_txs, kRecoverFee);
    CreateAndProcessBlock({shield_tx}, CScript() << OP_TRUE, /*chainstate=*/nullptr, /*use_mempool=*/false);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), kRebuildSunsetHeight - 1);
        BOOST_REQUIRE_EQUAL(chainman.GetShieldedMerkleTree().Size(), 1U);
        BOOST_REQUIRE(chainman.GetShieldedMerkleTree().HasCommitmentIndex());
        BOOST_REQUIRE_EQUAL(chainman.GetShieldedPoolBalance(), seeded_pool);
    }

    const CMutableTransaction rtx = BuildRecoveryExitTx();
    const CBlock recovery_block = CreateAndProcessBlock({rtx},
                                                        CScript() << OP_TRUE,
                                                        /*chainstate=*/nullptr,
                                                        /*use_mempool=*/false);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Height(), kRebuildSunsetHeight);
        BOOST_REQUIRE_EQUAL(chainman.ActiveChain().Tip()->GetBlockHash(), recovery_block.GetHash());
        BOOST_REQUIRE_EQUAL(chainman.GetShieldedPoolBalance(), seeded_pool - v.note.value);
        BOOST_REQUIRE(chainman.IsShieldedNullifierSpent(v.nullifier));
        BOOST_REQUIRE(chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
        BOOST_REQUIRE(chainman.DropShieldedCommitmentIndexForTest());
        BOOST_REQUIRE(!chainman.GetShieldedMerkleTree().HasCommitmentIndex());
    }

    BlockValidationState invalidate_state;
    CBlockIndex* recovery_index = WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(recovery_block.GetHash()));
    BOOST_REQUIRE(recovery_index != nullptr);
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(invalidate_state, recovery_index));
    BOOST_REQUIRE(invalidate_state.IsValid());

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainman.ActiveChain().Height(), kRebuildSunsetHeight - 1);
    BOOST_CHECK_EQUAL(chainman.GetShieldedMerkleTree().Size(), 1U);
    BOOST_CHECK(chainman.GetShieldedMerkleTree().HasCommitmentIndex());
    BOOST_CHECK_EQUAL(chainman.GetShieldedPoolBalance(), seeded_pool);
    BOOST_CHECK(!chainman.IsShieldedNullifierSpent(v.nullifier));
    BOOST_CHECK(!chainman.IsShieldedRecoveryExitCommitmentRetired(v.cm));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_mempool_cleanup_evicts_spent_nullifier, RecoveryExitChainSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    const auto tx = MakeTransactionRef(BuildRecoveryExitTx());
    const auto txid = GenTxid::Txid(tx->GetHash());

    AddRecoveryExitToMempool(pool, tx);
    LOCK2(cs_main, pool.cs);
    BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
    BOOST_REQUIRE(pool.exists(txid));
    BOOST_CHECK(!HasInvalidShieldedRecoveryExitMempoolState(*tx, chainman));
    BOOST_REQUIRE(chainman.InsertShieldedNullifiersForTest({v.nullifier}));
    BOOST_CHECK(HasInvalidShieldedRecoveryExitMempoolState(*tx, chainman));
    RemoveStaleShieldedAnchorMempoolTransactions(pool, chainman.ActiveChain(), chainman);
    BOOST_CHECK(!pool.exists(txid));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_mempool_cleanup_evicts_retired_commitment, RecoveryExitChainSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    const auto tx = MakeTransactionRef(BuildRecoveryExitTx());
    const auto txid = GenTxid::Txid(tx->GetHash());

    AddRecoveryExitToMempool(pool, tx);
    LOCK2(cs_main, pool.cs);
    BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
    BOOST_REQUIRE(pool.exists(txid));
    BOOST_CHECK(!HasInvalidShieldedRecoveryExitMempoolState(*tx, chainman));
    BOOST_REQUIRE(chainman.InsertShieldedRecoveryExitCommitmentsForTest({v.cm}));
    BOOST_CHECK(HasInvalidShieldedRecoveryExitMempoolState(*tx, chainman));
    RemoveStaleShieldedAnchorMempoolTransactions(pool, chainman.ActiveChain(), chainman);
    BOOST_CHECK(!pool.exists(txid));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_mempool_cleanup_evicts_missing_cached_retirements, RecoveryExitChainSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    const auto tx = MakeTransactionRef(BuildRecoveryExitTx());
    const auto txid = GenTxid::Txid(tx->GetHash());

    AddRecoveryExitToMempool(pool, tx);
    LOCK2(cs_main, pool.cs);
    BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
    BOOST_REQUIRE(pool.exists(txid));
    BOOST_REQUIRE(pool.m_shielded_nullifiers.erase(v.nullifier) == 1U);
    BOOST_REQUIRE(pool.m_shielded_recovery_commitments.erase(v.cm) == 1U);

    RemoveStaleShieldedAnchorMempoolTransactions(pool, chainman.ActiveChain(), chainman);
    BOOST_CHECK(!pool.exists(txid));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_targeted_block_cleanup_evicts_conflicting_entry, RecoveryExitChainSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    const auto recovery_tx = MakeTransactionRef(BuildRecoveryExitTx());
    const auto recovery_txid = GenTxid::Txid(recovery_tx->GetHash());

    CMutableTransaction unrelated_mtx;
    unrelated_mtx.vout.emplace_back(1 * COIN, CScript() << OP_TRUE);
    const auto unrelated_tx = MakeTransactionRef(unrelated_mtx);
    const auto unrelated_txid = GenTxid::Txid(unrelated_tx->GetHash());

    AddRecoveryExitToMempool(pool, recovery_tx);
    TestMemPoolEntryHelper entry;
    AddToMempool(pool, entry.FromTx(unrelated_tx));

    LOCK2(cs_main, pool.cs);
    BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
    BOOST_REQUIRE(pool.exists(recovery_txid));
    BOOST_REQUIRE(pool.exists(unrelated_txid));

    RemoveShieldedMempoolConflictsForBlock(pool,
                                           chainman.ActiveChain(),
                                           chainman,
                                           nullptr,
                                           {recovery_tx});

    BOOST_CHECK(!pool.exists(recovery_txid));
    BOOST_CHECK(pool.exists(unrelated_txid));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_same_note_replacement_under_optin_rbf, RecoveryExitChainSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    const RBFPolicy saved_rbf_policy = pool.m_opts.rbf_policy;
    pool.m_opts.rbf_policy = RBFPolicy::OptIn;

    const CScript script_pub_key = BuildP2MROutput(uint256::ONE);
    const CAmount low_fee = 2'000'000;
    const CAmount high_fee = 4'000'000;
    const auto low_tx = MakeTransactionRef(BuildRecoveryExitTx(low_fee, script_pub_key));
    const auto high_tx = MakeTransactionRef(BuildRecoveryExitTx(high_fee, script_pub_key));
    const auto low_txid = GenTxid::Txid(low_tx->GetHash());
    const auto high_txid = GenTxid::Txid(high_tx->GetHash());
    BOOST_REQUIRE(low_tx->GetHash() != high_tx->GetHash());

    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(2 * kRecoverValue));
    }

    const auto low_accept = WITH_LOCK(cs_main, return chainman.ProcessTransaction(low_tx));
    if (low_accept.m_result_type != MempoolAcceptResult::ResultType::VALID) {
        pool.m_opts.rbf_policy = saved_rbf_policy;
        BOOST_FAIL(strprintf("low-fee recovery-exit rejected: reason=%s debug=%s",
                             low_accept.m_state.GetRejectReason(),
                             low_accept.m_state.GetDebugMessage()));
    }
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.exists(low_txid)));

    const auto high_accept = WITH_LOCK(cs_main, return chainman.ProcessTransaction(high_tx));
    pool.m_opts.rbf_policy = saved_rbf_policy;
    BOOST_REQUIRE_MESSAGE(high_accept.m_result_type == MempoolAcceptResult::ResultType::VALID,
                          strprintf("replacement recovery-exit rejected: reason=%s debug=%s",
                                    high_accept.m_state.GetRejectReason(),
                                    high_accept.m_state.GetDebugMessage()));
    BOOST_CHECK(WITH_LOCK(pool.cs, return !pool.exists(low_txid)));
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.exists(high_txid)));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_template_selection_excludes_spent_nullifier, RecoveryExitChainSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    const auto tx = MakeTransactionRef(BuildRecoveryExitTx());
    const auto txid = GenTxid::Txid(tx->GetHash());

    AddRecoveryExitToMempool(pool, tx);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.InsertShieldedNullifiersForTest({v.nullifier}));
    }

    node::BlockAssembler::Options options;
    options.coinbase_output_script = CScript() << OP_TRUE;
    const auto block = PrepareBlock(m_node, options);
    BOOST_REQUIRE(block);
    for (const auto& block_tx : block->vtx) {
        BOOST_CHECK(block_tx->GetHash() != tx->GetHash());
    }
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.exists(txid)));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_template_selection_excludes_retired_commitment, RecoveryExitChainSetup)
{
    const ReVectors& v = Vectors();
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    const auto tx = MakeTransactionRef(BuildRecoveryExitTx());
    const auto txid = GenTxid::Txid(tx->GetHash());

    AddRecoveryExitToMempool(pool, tx);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.InsertShieldedRecoveryExitCommitmentsForTest({v.cm}));
    }

    node::BlockAssembler::Options options;
    options.coinbase_output_script = CScript() << OP_TRUE;
    const auto block = PrepareBlock(m_node, options);
    BOOST_REQUIRE(block);
    for (const auto& block_tx : block->vtx) {
        BOOST_CHECK(block_tx->GetHash() != tx->GetHash());
    }
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.exists(txid)));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_template_selection_caps_recovery_exit_wave, RecoveryExitChainSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    constexpr uint32_t tx_count{32};
    constexpr CAmount wave_fee{2'000'000};

    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(tx_count * kRecoverValue));
    }

    for (uint32_t i = 0; i < tx_count; ++i) {
        const auto tx = MakeTransactionRef(BuildRecoveryExitTxForTemplatePolicyIndex(i, wave_fee));
        AddRecoveryExitToMempool(pool, tx, wave_fee);
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(pool.cs, return pool.size()), tx_count);

    node::BlockAssembler::Options options;
    options.coinbase_output_script = CScript() << OP_TRUE;
    options.test_block_validity = false;
    const auto block = PrepareBlock(m_node, options);
    BOOST_REQUIRE(block);

    uint32_t recovery_exit_txs{0};
    for (const auto& block_tx : block->vtx) {
        if (IsRecoveryExitTx(*block_tx)) {
            ++recovery_exit_txs;
        }
    }

    BOOST_CHECK_EQUAL(recovery_exit_txs, 16U);
    BOOST_REQUIRE(node::BlockAssembler::m_last_block_template_recovery_exit_txs.has_value());
    BOOST_REQUIRE(node::BlockAssembler::m_last_block_template_policy_verify_units.has_value());
    BOOST_REQUIRE(node::BlockAssembler::m_last_block_template_policy_skipped_txs.has_value());
    BOOST_REQUIRE(node::BlockAssembler::m_last_block_template_policy_candidate_evaluations.has_value());
    BOOST_CHECK_EQUAL(*node::BlockAssembler::m_last_block_template_recovery_exit_txs, 16);
    BOOST_CHECK_EQUAL(*node::BlockAssembler::m_last_block_template_policy_verify_units, 1600);
    BOOST_CHECK_GT(*node::BlockAssembler::m_last_block_template_policy_candidate_evaluations, 16);
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_validation_fallback_preserves_transparent_mempool, RecoveryExitChainSetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);

    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(2 * kRecoverValue));
    }

    const CScript transparent_destination = GetScriptForDestination(WitnessV2P2MR{GetRandHash()});
    const CAmount transparent_fee{10'000};
    BOOST_REQUIRE_GT(m_coinbase_txns.at(0)->vout[0].nValue, transparent_fee);
    const CMutableTransaction transparent_mtx = CreateValidMempoolTransaction(
        m_coinbase_txns.at(0),
        /*input_vout=*/0,
        /*input_height=*/0,
        coinbaseKey,
        transparent_destination,
        /*output_amount=*/m_coinbase_txns.at(0)->vout[0].nValue - transparent_fee,
        /*submit=*/false);
    {
        LOCK(cs_main);
        const MempoolAcceptResult transparent_result{
            chainman.ProcessTransaction(MakeTransactionRef(transparent_mtx))};
        BOOST_REQUIRE_MESSAGE(
            transparent_result.m_result_type == MempoolAcceptResult::ResultType::VALID,
            "transparent transaction rejected: " << transparent_result.m_state.ToString());
    }
    const uint256 transparent_txid = transparent_mtx.GetHash();

    constexpr CAmount recovery_fee{2'000'000};
    const auto recovery_tx = MakeTransactionRef(
        BuildRecoveryExitTxForTemplatePolicyIndex(/*index=*/999, recovery_fee));
    AddRecoveryExitToMempool(pool, recovery_tx, recovery_fee);

    BOOST_CHECK_EQUAL(WITH_LOCK(pool.cs, return pool.size()), 2U);

    node::BlockAssembler::Options options;
    options.coinbase_output_script = CScript() << OP_TRUE;
    const auto block = PrepareBlock(m_node, options);
    BOOST_REQUIRE(block);

    bool found_recovery_exit{false};
    bool found_transparent{false};
    for (const auto& block_tx : block->vtx) {
        found_recovery_exit = found_recovery_exit || block_tx->GetHash() == recovery_tx->GetHash();
        found_transparent = found_transparent || block_tx->GetHash() == transparent_txid;
    }

    BOOST_CHECK(!found_recovery_exit);
    BOOST_CHECK(found_transparent);
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_template_filter_excludes_all_exits_when_pending_exceeds_velocity_capacity,
                        RecoveryExitVelocitySetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    constexpr uint32_t recovery_tx_count{4};
    constexpr CAmount recovery_fee{2'000'000};
    constexpr CAmount transparent_fee{10'000};

    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(recovery_tx_count * kRecoverValue));
        BOOST_REQUIRE(chainman.GetConsensus().IsShieldedSunsetActive(kSunsetHeight));
        BOOST_REQUIRE(chainman.GetConsensus().IsShieldedUnshieldVelocityCapActive(kSunsetHeight));
    }

    for (uint32_t i = 0; i < recovery_tx_count; ++i) {
        const auto tx = MakeTransactionRef(BuildRecoveryExitTxForTemplatePolicyIndex(i, recovery_fee));
        AddRecoveryExitToMempool(pool, tx, recovery_fee);
    }

    const auto transparent_tx = MakeTransactionRef(CreateValidMempoolTransaction(
        m_coinbase_txns.at(0),
        /*input_vout=*/0,
        /*input_height=*/1,
        coinbaseKey,
        CScript() << OP_TRUE,
        m_coinbase_txns.at(0)->vout[0].nValue - transparent_fee,
        /*submit=*/false));
    AddTransparentSpendToMempool(pool, transparent_tx, transparent_fee);
    BOOST_CHECK_EQUAL(WITH_LOCK(pool.cs, return pool.size()), recovery_tx_count + 1);

    node::BlockAssembler::Options options;
    options.coinbase_output_script = CScript() << OP_TRUE;
    const auto block = PrepareBlock(m_node, options);
    BOOST_REQUIRE(block);

    uint32_t recovery_exit_txs{0};
    bool found_transparent_tx{false};
    for (const auto& block_tx : block->vtx) {
        if (IsRecoveryExitTx(*block_tx)) {
            ++recovery_exit_txs;
        }
        if (block_tx->GetHash() == transparent_tx->GetHash()) {
            found_transparent_tx = true;
        }
    }

    BOOST_CHECK_EQUAL(recovery_exit_txs, 0U);
    BOOST_CHECK(found_transparent_tx);
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.exists(GenTxid::Txid(transparent_tx->GetHash()))));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_template_filter_excludes_multi_spend_v2_send_exits_when_pending_exceeds_velocity_capacity,
                        RecoveryExitVelocitySetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    constexpr uint32_t spend_count{3};
    constexpr CAmount send_fee{2'000'000};
    constexpr CAmount transparent_fee{10'000};

    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(spend_count * kRecoverValue));
        BOOST_REQUIRE(chainman.GetConsensus().IsShieldedSunsetActive(kSunsetHeight));
        BOOST_REQUIRE(chainman.GetConsensus().IsShieldedUnshieldVelocityCapActive(kSunsetHeight));
    }

    const auto send_tx = MakeTransactionRef(
        BuildV2SendExitTxForTemplatePolicyIndex(/*index=*/77, spend_count, send_fee));
    AddV2SendExitToMempool(pool, send_tx, send_fee);

    const auto transparent_tx = MakeTransactionRef(CreateValidMempoolTransaction(
        m_coinbase_txns.at(0),
        /*input_vout=*/0,
        /*input_height=*/1,
        coinbaseKey,
        CScript() << OP_TRUE,
        m_coinbase_txns.at(0)->vout[0].nValue - transparent_fee,
        /*submit=*/false));
    AddTransparentSpendToMempool(pool, transparent_tx, transparent_fee);
    BOOST_CHECK_EQUAL(WITH_LOCK(pool.cs, return pool.size()), 2U);

    node::BlockAssembler::Options options;
    options.coinbase_output_script = CScript() << OP_TRUE;
    const auto block = PrepareBlock(m_node, options);
    BOOST_REQUIRE(block);

    bool found_v2_send{false};
    bool found_transparent_tx{false};
    for (const auto& block_tx : block->vtx) {
        if (IsV2SendTx(*block_tx)) {
            found_v2_send = true;
        }
        if (block_tx->GetHash() == transparent_tx->GetHash()) {
            found_transparent_tx = true;
        }
    }

    BOOST_CHECK(!found_v2_send);
    BOOST_CHECK(found_transparent_tx);
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.exists(GenTxid::Txid(send_tx->GetHash()))));
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.exists(GenTxid::Txid(transparent_tx->GetHash()))));
}

BOOST_FIXTURE_TEST_CASE(recovery_exit_template_filter_allows_exits_when_pending_fits_velocity_capacity,
                        RecoveryExitVelocitySetup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CTxMemPool& pool = *Assert(m_node.mempool);
    constexpr uint32_t recovery_tx_count{2};
    constexpr CAmount recovery_fee{2'000'000};

    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.EnsureShieldedStateInitialized());
        BOOST_REQUIRE(chainman.SetShieldedPoolBalanceForTest(4 * kRecoverValue));
        BOOST_REQUIRE(chainman.GetConsensus().IsShieldedSunsetActive(kSunsetHeight));
        BOOST_REQUIRE(chainman.GetConsensus().IsShieldedUnshieldVelocityCapActive(kSunsetHeight));
    }

    for (uint32_t i = 0; i < recovery_tx_count; ++i) {
        const auto tx = MakeTransactionRef(BuildRecoveryExitTxForTemplatePolicyIndex(i, recovery_fee));
        AddRecoveryExitToMempool(pool, tx, recovery_fee);
    }

    node::BlockAssembler::Options options;
    options.coinbase_output_script = CScript() << OP_TRUE;
    options.test_block_validity = false;
    const auto block = PrepareBlock(m_node, options);
    BOOST_REQUIRE(block);

    uint32_t recovery_exit_txs{0};
    for (const auto& block_tx : block->vtx) {
        if (IsRecoveryExitTx(*block_tx)) {
            ++recovery_exit_txs;
        }
    }

    BOOST_CHECK_EQUAL(recovery_exit_txs, recovery_tx_count);
}

BOOST_AUTO_TEST_SUITE_END()

#if defined(_WIN32)
#pragma pop_macro("OPAQUE")
#endif
