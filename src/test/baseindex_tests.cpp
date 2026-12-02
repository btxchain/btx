// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blockfilter.h>
#include <index/blockfilterindex.h>
#include <index/coinstatsindex.h>
#include <interfaces/chain.h>
#include <node/blockstorage.h>
#include <script/script.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <util/byte_units.h>
#include <util/check.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>

// Tests of generic BaseIndex functionality that is independent of which
// concrete index is being used. CoinStatsIndex and BlockFilterIndex are used
// here merely as convenient instantiations of BaseIndex. The prune lock case
// uses BlockFilterIndex because -blockfilterindex is the prune-capable index a
// node can enable.
BOOST_AUTO_TEST_SUITE(baseindex_tests)

// An index must not commit ahead of the durable UTXO tip. Otherwise an
// unclean restart could leave it unable to rewind through unflushed blocks.
BOOST_FIXTURE_TEST_CASE(baseindex_no_commit_ahead_of_flush, TestChain100Setup)
{
    Chainstate& chainstate{Assert(m_node.chainman)->ActiveChainstate()};
    auto sync_index = [&](bool do_flush, int expected_sync_height, int expected_commit_height) {
        CoinStatsIndex index{interfaces::MakeChain(m_node), /*n_cache_size=*/1_MiB};
        BOOST_REQUIRE(index.Init());
        index.Sync();
        if (do_flush) {
            chainstate.ForceFlushStateToDisk();
            m_node.chain->context()->validation_signals->SyncWithValidationInterfaceQueue();
        }
        BOOST_CHECK_EQUAL(index.GetSummary().best_block_height, expected_sync_height);
        index.Stop();

        // Reinitialize to observe only the state that actually reached disk.
        BOOST_REQUIRE(index.Init());
        BOOST_CHECK_EQUAL(index.GetSummary().best_block_height, expected_commit_height);
        index.Stop();
    };

    // Syncing alone must not commit beyond the never-flushed chainstate.
    sync_index(/*do_flush=*/false, /*expected_sync_height=*/100, /*expected_commit_height=*/0);

    // Once the chainstate flush and its callback complete, the index can commit.
    sync_index(/*do_flush=*/true, /*expected_sync_height=*/100, /*expected_commit_height=*/100);

    // A newly connected but unflushed block remains in memory only.
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    sync_index(/*do_flush=*/false, /*expected_sync_height=*/101, /*expected_commit_height=*/100);
}

// An unpruned node restarted with -prune and a newly added index must not
// prune blocks the index has yet to sync. Before the index has a best block,
// its prune lock must hold every block from genesis.
BOOST_FIXTURE_TEST_CASE(baseindex_prune_lock_before_first_block, TestChain100Setup)
{
    // Index prune locks are registered whether or not -prune is set, so no prune-mode fixture is needed.
    node::BlockManager& blockman{Assert(m_node.chainman)->m_blockman};

    // Deliver queued notifications for the fixture's blocks first, so none
    // reach the index after Sync() below.
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    BlockFilterIndex index{interfaces::MakeChain(m_node), BlockFilterType::BASIC, /*n_cache_size=*/1_MiB, /*f_memory=*/true};
    BOOST_CHECK(WITH_LOCK(::cs_main, return !blockman.PruneLockExists(index.GetName())));

    // The new index has no best block yet.
    BOOST_REQUIRE(index.Init());
    BOOST_CHECK(!index.GetSummary().synced);
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(blockman.PruneLockExists(index.GetName()));
        BOOST_CHECK_EQUAL(blockman.m_prune_locks.at(index.GetName()).height_first, uint64_t{0});
    }

    // Once the index has synced, the lock follows its best block.
    index.Sync();
    BOOST_CHECK_EQUAL(index.GetSummary().best_block_height, 100);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return blockman.m_prune_locks.at(index.GetName()).height_first), uint64_t{100});
    index.Stop();
}

BOOST_AUTO_TEST_SUITE_END()
