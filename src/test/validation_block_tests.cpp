// Copyright (c) 2018-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <node/miner.h>
#include <pow.h>
#include <script/pqm.h>
#include <test/util/mining.h>
#include <random.h>
#include <test/util/random.h>
#include <test/util/script.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

using node::BlockAssembler;

namespace validation_block_tests {
namespace {
CScript BuildOpTrueP2MROutput()
{
    static const std::vector<unsigned char> k_leaf_script{static_cast<unsigned char>(OP_TRUE)};
    static const uint256 k_merkle_root = ComputeP2MRMerkleRoot({ComputeP2MRLeafHash(P2MR_LEAF_VERSION, k_leaf_script)});
    CScript out;
    out << OP_2 << std::vector<unsigned char>(k_merkle_root.begin(), k_merkle_root.end());
    return out;
}
} // namespace

struct MinerTestingSetup : public RegTestingSetup {
    MinerTestingSetup()
    {
        Assert(m_node.mempool)->m_opts.require_standard = false;
    }
    std::shared_ptr<CBlock> Block(const uint256& prev_hash);
    std::shared_ptr<const CBlock> GoodBlock(const uint256& prev_hash);
    std::shared_ptr<const CBlock> BadBlock(const uint256& prev_hash);
    std::shared_ptr<CBlock> FinalizeBlock(std::shared_ptr<CBlock> pblock);
    void BuildChain(const uint256& root, int height, const unsigned int invalid_rate, const unsigned int branch_rate, const unsigned int max_size, std::vector<std::shared_ptr<const CBlock>>& blocks);
};
} // namespace validation_block_tests

BOOST_FIXTURE_TEST_SUITE(validation_block_tests, MinerTestingSetup)

struct TestSubscriber final : public CValidationInterface {
    uint256 m_expected_tip;

    explicit TestSubscriber(uint256 tip) : m_expected_tip(tip) {}

    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override
    {
        BOOST_CHECK_EQUAL(m_expected_tip, pindexNew->GetBlockHash());
    }

    void BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        BOOST_CHECK_EQUAL(m_expected_tip, block->hashPrevBlock);
        BOOST_CHECK_EQUAL(m_expected_tip, pindex->pprev->GetBlockHash());

        m_expected_tip = block->GetHash();
    }

    void BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override
    {
        BOOST_CHECK_EQUAL(m_expected_tip, block->GetHash());
        BOOST_CHECK_EQUAL(m_expected_tip, pindex->GetBlockHash());

        m_expected_tip = block->hashPrevBlock;
    }
};

std::shared_ptr<CBlock> MinerTestingSetup::Block(const uint256& prev_hash)
{
    static int i = 0;
    static uint64_t time = Params().GenesisBlock().nTime;

    BlockAssembler::Options options;
    options.coinbase_output_script = CScript{} << OP_RETURN << i++;
    auto ptemplate = BlockAssembler{m_node.chainman->ActiveChainstate(), m_node.mempool.get(), options, m_node}.CreateNewBlock();
    auto pblock = std::make_shared<CBlock>(ptemplate->block);
    pblock->hashPrevBlock = prev_hash;
    pblock->nTime = ++time;

    // Make the coinbase transaction with two outputs:
    // One zero-value one that has a unique pubkey to make sure that blocks at the same height can have a different hash
    // Another one that has the coinbase reward in a P2MR output with an OP_TRUE leaf to make it easy to spend
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vout.resize(2);
    txCoinbase.vout[1].scriptPubKey = BuildOpTrueP2MROutput();
    txCoinbase.vout[1].nValue = txCoinbase.vout[0].nValue;
    txCoinbase.vout[0].nValue = 0;
    txCoinbase.vin[0].scriptWitness.SetNull();
    // Always pad with OP_0 at the end to avoid bad-cb-length error
    txCoinbase.vin[0].scriptSig = CScript{} << WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(prev_hash)->nHeight + 1) << OP_0;
    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));

    return pblock;
}

std::shared_ptr<CBlock> MinerTestingSetup::FinalizeBlock(std::shared_ptr<CBlock> pblock)
{
    const Consensus::Params& consensus{Params().GetConsensus()};
    const CBlockIndex* prev_block{WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(pblock->hashPrevBlock))};
    m_node.chainman->GenerateCoinbaseCommitment(*pblock, prev_block);

    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
    const uint32_t block_height{prev_block ? static_cast<uint32_t>(prev_block->nHeight + 1) : 0};
    if (prev_block) {
        pblock->nBits = GetNextWorkRequired(prev_block, pblock.get(), consensus);
    }
    BOOST_REQUIRE_MESSAGE(MineHeaderForConsensus(
                              *pblock,
                              block_height,
                              consensus,
                              5'000'000,
                              prev_block ? std::optional<int64_t>{prev_block->GetMedianTimePast()} : std::nullopt),
                          "failed to mine test block for active consensus");

    // submit block header, so that miner can get the block height from the
    // global state and the node has the topology of the chain
    BlockValidationState ignored;
    BOOST_CHECK_MESSAGE(Assert(m_node.chainman)->ProcessNewBlockHeaders({{pblock->GetBlockHeader()}}, true, ignored), ignored.ToString());

    return pblock;
}

// construct a valid block
std::shared_ptr<const CBlock> MinerTestingSetup::GoodBlock(const uint256& prev_hash)
{
    return FinalizeBlock(Block(prev_hash));
}

// construct an invalid block (but with a valid header)
std::shared_ptr<const CBlock> MinerTestingSetup::BadBlock(const uint256& prev_hash)
{
    auto pblock = Block(prev_hash);

    CMutableTransaction coinbase_spend;
    coinbase_spend.vin.emplace_back(COutPoint(pblock->vtx[0]->GetHash(), 0), CScript(), 0);
    coinbase_spend.vout.push_back(pblock->vtx[0]->vout[0]);

    CTransactionRef tx = MakeTransactionRef(coinbase_spend);
    pblock->vtx.push_back(tx);

    auto ret = FinalizeBlock(pblock);
    return ret;
}

// NOLINTNEXTLINE(misc-no-recursion)
void MinerTestingSetup::BuildChain(const uint256& root, int height, const unsigned int invalid_rate, const unsigned int branch_rate, const unsigned int max_size, std::vector<std::shared_ptr<const CBlock>>& blocks)
{
    if (height <= 0 || blocks.size() >= max_size) return;

    bool gen_invalid = m_rng.randrange(100U) < invalid_rate;
    bool gen_fork = m_rng.randrange(100U) < branch_rate;

    const std::shared_ptr<const CBlock> pblock = gen_invalid ? BadBlock(root) : GoodBlock(root);
    blocks.push_back(pblock);
    if (!gen_invalid) {
        BuildChain(pblock->GetHash(), height - 1, invalid_rate, branch_rate, max_size, blocks);
    }

    if (gen_fork) {
        blocks.push_back(GoodBlock(root));
        BuildChain(blocks.back()->GetHash(), height - 1, invalid_rate, branch_rate, max_size, blocks);
    }
}

BOOST_AUTO_TEST_CASE(processnewblock_signals_ordering)
{
    // build a large-ish chain that's likely to have some forks
    std::vector<std::shared_ptr<const CBlock>> blocks;
    while (blocks.size() < 50) {
        blocks.clear();
        BuildChain(Params().GenesisBlock().GetHash(), 100, 15, 10, 500, blocks);
    }

    bool ignored;
    // Connect the genesis block and drain any outstanding events
    BOOST_CHECK(Assert(m_node.chainman)->ProcessNewBlock(std::make_shared<CBlock>(Params().GenesisBlock()), true, true, &ignored));
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    // subscribe to events (this subscriber will validate event ordering)
    const CBlockIndex* initial_tip = nullptr;
    {
        LOCK(cs_main);
        initial_tip = m_node.chainman->ActiveChain().Tip();
    }
    auto sub = std::make_shared<TestSubscriber>(initial_tip->GetBlockHash());
    m_node.validation_signals->RegisterSharedValidationInterface(sub);

    // create a bunch of threads that repeatedly process a block generated above at random
    // this will create parallelism and randomness inside validation - the ValidationInterface
    // will subscribe to events generated during block validation and assert on ordering invariance
    std::vector<std::thread> threads;
    threads.reserve(10);
    for (int i = 0; i < 10; i++) {
        threads.emplace_back([&]() {
            bool ignored;
            FastRandomContext insecure;
            for (int i = 0; i < 1000; i++) {
                const auto& block = blocks[insecure.randrange(blocks.size() - 1)];
                Assert(m_node.chainman)->ProcessNewBlock(block, true, true, &ignored);
            }

            // to make sure that eventually we process the full chain - do it here
            for (const auto& block : blocks) {
                if (block->vtx.size() == 1) {
                    bool processed = Assert(m_node.chainman)->ProcessNewBlock(block, true, true, &ignored);
                    assert(processed);
                }
            }
        });
    }

    for (auto& t : threads) {
        t.join();
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    m_node.validation_signals->UnregisterSharedValidationInterface(sub);

    LOCK(cs_main);
    BOOST_CHECK_EQUAL(sub->m_expected_tip, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
}

/**
 * Test that mempool updates happen atomically with reorgs.
 *
 * This prevents RPC clients, among others, from retrieving immediately-out-of-date mempool data
 * during large reorgs.
 *
 * The test verifies this by creating a chain of `num_txs` blocks, matures their coinbases, and then
 * submits txns spending from their coinbase to the mempool. A fork chain is then processed,
 * invalidating the txns and evicting them from the mempool.
 *
 * We verify that the mempool updates atomically by polling it continuously
 * from another thread during the reorg and checking that its size only changes
 * once. The size changing exactly once indicates that the polling thread's
 * view of the mempool is either consistent with the chain state before reorg,
 * or consistent with the chain state after the reorg, and not just consistent
 * with some intermediate state during the reorg.
 */
BOOST_AUTO_TEST_CASE(mempool_locks_reorg)
{
    bool ignored;
    auto ProcessBlock = [&](std::shared_ptr<const CBlock> block) -> bool {
        return Assert(m_node.chainman)->ProcessNewBlock(block, /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/&ignored);
    };

    // Process all mined blocks
    BOOST_REQUIRE(ProcessBlock(std::make_shared<CBlock>(Params().GenesisBlock())));
    auto last_mined = GoodBlock(Params().GenesisBlock().GetHash());
    BOOST_REQUIRE(ProcessBlock(last_mined));

    // Run the test multiple times
    for (int test_runs = 3; test_runs > 0; --test_runs) {
        BOOST_CHECK_EQUAL(last_mined->GetHash(), WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip()->GetBlockHash()));

        // Later on split from here
        const uint256 split_hash{last_mined->hashPrevBlock};

        // Create a bunch of transactions to spend the miner rewards of the
        // most recent blocks
        std::vector<CTransactionRef> txs;
        for (int num_txs = 22; num_txs > 0; --num_txs) {
            CMutableTransaction mtx;
            mtx.vin.emplace_back(COutPoint{last_mined->vtx[0]->GetHash(), 1}, CScript{});
            mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>{static_cast<unsigned char>(OP_TRUE)});
            mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>{P2MR_LEAF_VERSION});
            mtx.vout.push_back(last_mined->vtx[0]->vout[1]);
            mtx.vout[0].nValue -= 1000;
            txs.push_back(MakeTransactionRef(mtx));

            last_mined = GoodBlock(last_mined->GetHash());
            BOOST_REQUIRE(ProcessBlock(last_mined));
        }

        // Mature the inputs of the txs
        for (int j = COINBASE_MATURITY; j > 0; --j) {
            last_mined = GoodBlock(last_mined->GetHash());
            BOOST_REQUIRE(ProcessBlock(last_mined));
        }

        // Mine a reorg (and hold it back) before adding the txs to the mempool
        const uint256 tip_init{last_mined->GetHash()};

        std::vector<std::shared_ptr<const CBlock>> reorg;
        last_mined = GoodBlock(split_hash);
        reorg.push_back(last_mined);
        for (size_t j = COINBASE_MATURITY + txs.size() + 1; j > 0; --j) {
            last_mined = GoodBlock(last_mined->GetHash());
            reorg.push_back(last_mined);
        }

        // Add the txs to the tx pool
        {
            LOCK(cs_main);
            for (const auto& tx : txs) {
                const MempoolAcceptResult result = m_node.chainman->ProcessTransaction(tx);
                BOOST_REQUIRE(result.m_result_type == MempoolAcceptResult::ResultType::VALID);
            }
        }

        // Check that all txs are in the pool
        {
            BOOST_CHECK_EQUAL(m_node.mempool->size(), txs.size());
        }

        // Run a thread that simulates an RPC caller that is polling while
        // validation is doing a reorg
        std::thread rpc_thread{[&]() {
            // This thread is checking that the mempool either contains all of
            // the transactions invalidated by the reorg, or none of them, and
            // not some intermediate amount.
            while (true) {
                LOCK(m_node.mempool->cs);
                if (m_node.mempool->size() == 0) {
                    // We are done with the reorg
                    break;
                }
                // Internally, we might be in the middle of the reorg, but
                // externally the reorg to the most-proof-of-work chain should
                // be atomic. So the caller assumes that the returned mempool
                // is consistent. That is, it has all txs that were there
                // before the reorg.
                assert(m_node.mempool->size() == txs.size());
                continue;
            }
            LOCK(cs_main);
            // We are done with the reorg, so the tip must have changed
            assert(tip_init != m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }};

        // Submit the reorg in this thread to invalidate and remove the txs from the tx pool
        for (const auto& b : reorg) {
            ProcessBlock(b);
        }
        // Check that the reorg was eventually successful
        BOOST_CHECK_EQUAL(last_mined->GetHash(), WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip()->GetBlockHash()));

        // We can join the other thread, which returns when the reorg was successful
        rpc_thread.join();
    }
}

BOOST_AUTO_TEST_CASE(try_sync_validation_queue_timeout)
{
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    std::mutex mutex;
    std::condition_variable cv;
    bool release{false};
    m_node.validation_signals->CallFunctionInValidationInterfaceQueue([&] {
        std::unique_lock lock{mutex};
        cv.wait(lock, [&] { return release; });
    });

    const auto started{std::chrono::steady_clock::now()};
    const auto result{m_node.validation_signals->TrySyncWithValidationInterfaceQueue(
        std::chrono::milliseconds{200})};
    BOOST_CHECK(result == ValidationQueueSyncResult::TimedOut);
    BOOST_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds{2});

    {
        std::lock_guard lock{mutex};
        release = true;
    }
    cv.notify_all();
    BOOST_CHECK(
        m_node.validation_signals->TrySyncWithValidationInterfaceQueue(
            std::chrono::seconds{5}) == ValidationQueueSyncResult::Completed);
}

BOOST_AUTO_TEST_CASE(activatebestchain_does_not_block_on_stuck_subscriber)
{
    // Live 2026-08-15: a 17-block reorg onto the validator branch connected
    // back to the starting height, then ActivateBestChain drained the
    // validation-interface queue with an unbounded wait. A stuck subscriber
    // pinned submitblock / ProcessNewBlock and Shutdown never reached the
    // durable flush. Drain now times out and activation must continue.
    bool ignored;
    auto ProcessBlock = [&](const std::shared_ptr<const CBlock>& block) {
        return Assert(m_node.chainman)->ProcessNewBlock(
            block, /*force_processing=*/true, /*min_pow_checked=*/true,
            /*new_block=*/&ignored);
    };

    BOOST_REQUIRE(ProcessBlock(std::make_shared<CBlock>(Params().GenesisBlock())));
    const auto split{GoodBlock(Params().GenesisBlock().GetHash())};
    BOOST_REQUIRE(ProcessBlock(split));

    std::shared_ptr<const CBlock> last_a{split};
    for (int i = 0; i < 11; ++i) {
        last_a = GoodBlock(last_a->GetHash());
        BOOST_REQUIRE(ProcessBlock(last_a));
    }

    struct BlockingDisconnectSubscriber final : public CValidationInterface {
        std::atomic<bool> entered{false};
        std::mutex mutex;
        std::condition_variable cv;
        bool release{false};

        void BlockDisconnected(
            const std::shared_ptr<const CBlock>&,
            const CBlockIndex*) override
        {
            entered = true;
            std::unique_lock lock{mutex};
            cv.wait(lock, [&] { return release; });
        }
    };
    auto sub{std::make_shared<BlockingDisconnectSubscriber>()};
    m_node.validation_signals->RegisterSharedValidationInterface(sub);

    std::vector<std::shared_ptr<const CBlock>> branch_b;
    auto last_b{GoodBlock(split->GetHash())};
    branch_b.push_back(last_b);
    // One extra block past branch A so most-work is still ahead after ABC
    // reconnects to the starting height and would otherwise drain.
    for (int i = 0; i < 12; ++i) {
        last_b = GoodBlock(last_b->GetHash());
        branch_b.push_back(last_b);
    }

    const auto started{std::chrono::steady_clock::now()};
    for (const auto& block : branch_b) {
        BOOST_REQUIRE(ProcessBlock(block));
    }
    const auto elapsed{std::chrono::steady_clock::now() - started};
    BOOST_CHECK_MESSAGE(
        elapsed < std::chrono::seconds{20},
        "ProcessNewBlock remained blocked on a stuck validation subscriber");
    BOOST_CHECK(sub->entered);
    BOOST_CHECK_EQUAL(
        last_b->GetHash(),
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(),
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()));

    {
        std::lock_guard lock{sub->mutex};
        sub->release = true;
    }
    sub->cv.notify_all();
    m_node.validation_signals->UnregisterSharedValidationInterface(sub);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
}

BOOST_AUTO_TEST_CASE(witness_commitment_index)
{
    LOCK(Assert(m_node.chainman)->GetMutex());
    CScript pubKey;
    pubKey << 1 << OP_TRUE;
    BlockAssembler::Options options;
    options.coinbase_output_script = pubKey;
    auto ptemplate = BlockAssembler{m_node.chainman->ActiveChainstate(), m_node.mempool.get(), options, m_node}.CreateNewBlock();
    CBlock pblock = ptemplate->block;

    CTxOut witness;
    witness.scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
    witness.scriptPubKey[0] = OP_RETURN;
    witness.scriptPubKey[1] = 0x24;
    witness.scriptPubKey[2] = 0xaa;
    witness.scriptPubKey[3] = 0x21;
    witness.scriptPubKey[4] = 0xa9;
    witness.scriptPubKey[5] = 0xed;

    // A witness larger than the minimum size is still valid
    CTxOut min_plus_one = witness;
    min_plus_one.scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT + 1);

    CTxOut invalid = witness;
    invalid.scriptPubKey[0] = OP_VERIFY;

    CMutableTransaction txCoinbase(*pblock.vtx[0]);
    txCoinbase.vout.resize(4);
    txCoinbase.vout[0] = witness;
    txCoinbase.vout[1] = witness;
    txCoinbase.vout[2] = min_plus_one;
    txCoinbase.vout[3] = invalid;
    pblock.vtx[0] = MakeTransactionRef(std::move(txCoinbase));

    BOOST_CHECK_EQUAL(GetWitnessCommitmentIndex(pblock), 2);
}

/**
 * Selfish-mining mitigation: randomized equal-work tie-breaking.
 *
 * Build two sibling blocks of EQUAL total work that both extend the genesis
 * block (same height => same nChainWork). With -randomtiebreak enabled and a
 * fixed seed, the active tip must be the sibling with the smaller per-node
 * tie-break key Hash(seed || blockhash) -- regardless of which one arrived
 * first. We deliberately submit the LARGER-key block first, so that if the node
 * were still using legacy first-seen-wins the wrong block would win; the test
 * therefore proves the tie-break is decided by the random key, not arrival order.
 */
BOOST_AUTO_TEST_CASE(random_tiebreak_equal_work)
{
    using node::g_random_tiebreak_enabled;
    using node::g_tiebreak_seed;
    using node::SetRandomTiebreak;

    bool ignored;
    auto ProcessBlock = [&](const std::shared_ptr<const CBlock>& block) -> bool {
        return Assert(m_node.chainman)->ProcessNewBlock(block, /*force_processing=*/true, /*min_pow_checked=*/true, /*new_block=*/&ignored);
    };
    auto Tip = [&]() -> uint256 {
        return WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip()->GetBlockHash());
    };

    // Enable the policy with a fixed, known seed for determinism in the test.
    const uint256 seed{uint256::FromHex(std::string(63, '0') + "1").value()};
    SetRandomTiebreak(/*enabled=*/true, &seed);
    BOOST_REQUIRE(g_random_tiebreak_enabled);
    BOOST_REQUIRE_EQUAL(g_tiebreak_seed, seed);

    // Connect genesis.
    BOOST_REQUIRE(ProcessBlock(std::make_shared<CBlock>(Params().GenesisBlock())));

    // Two competing equal-work siblings extending genesis. GoodBlock embeds a
    // unique coinbase counter, so the two blocks have distinct hashes.
    const uint256 root{Params().GenesisBlock().GetHash()};
    auto block_a = GoodBlock(root);
    auto block_b = GoodBlock(root);
    BOOST_REQUIRE_NE(block_a->GetHash(), block_b->GetHash());

    // Compute the per-node tie-break keys the comparator will use and identify
    // the expected winner (smaller key) and the order that defeats first-seen.
    const uint256 key_a{Hash(seed, block_a->GetHash())};
    const uint256 key_b{Hash(seed, block_b->GetHash())};
    BOOST_REQUIRE_NE(key_a, key_b);
    const auto& expected_winner = (key_a < key_b) ? block_a : block_b;
    const auto& first_to_submit  = (key_a < key_b) ? block_b : block_a; // larger key first
    const auto& second_to_submit = (key_a < key_b) ? block_a : block_b;

    BOOST_REQUIRE(ProcessBlock(first_to_submit));
    // After only the first (larger-key) block, it is the sole candidate and tip.
    BOOST_CHECK_EQUAL(Tip(), first_to_submit->GetHash());

    BOOST_REQUIRE(ProcessBlock(second_to_submit));
    // The smaller-key block must now be preferred even though it arrived second,
    // i.e. random tie-breaking overrode first-seen-wins for equal work.
    BOOST_CHECK_EQUAL(Tip(), expected_winner->GetHash());

    // An explicit preciousblock call comes before the random key, and the latest call wins.
    const auto MakePrecious = [&](const std::shared_ptr<const CBlock>& block) {
        CBlockIndex* index{WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(block->GetHash()))};
        BOOST_REQUIRE(index);
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().PreciousBlock(state, index));
    };
    for (const auto& block : {first_to_submit, second_to_submit, first_to_submit}) {
        MakePrecious(block);
        BOOST_CHECK_EQUAL(Tip(), block->GetHash());
    }

    // Restore default (off) so we do not leak state into other test cases.
    SetRandomTiebreak(/*enabled=*/false);
}
BOOST_AUTO_TEST_SUITE_END()
