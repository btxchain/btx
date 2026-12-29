// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <psbt.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(psbt_tests, BasicTestingSetup)

static PSBTProprietary MakeProprietary(uint64_t subtype, uint8_t key_data, uint8_t value)
{
    return PSBTProprietary{
        .subtype = subtype,
        .identifier = {'p', 's', 'b', 't'},
        .key = {key_data},
        .value = {value},
    };
}

BOOST_AUTO_TEST_CASE(merge_proprietary_fields)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{});
    tx.vout.emplace_back(0, CScript{});

    PartiallySignedTransaction left(tx);
    PartiallySignedTransaction right(tx);

    const auto left_prop = MakeProprietary(/*subtype=*/1, /*key_data=*/0x01, /*value=*/0xaa);
    const auto right_prop = MakeProprietary(/*subtype=*/2, /*key_data=*/0x02, /*value=*/0xbb);

    left.m_proprietary.insert(left_prop);
    left.inputs[0].m_proprietary.insert(left_prop);
    left.outputs[0].m_proprietary.insert(left_prop);

    right.m_proprietary.insert(right_prop);
    right.inputs[0].m_proprietary.insert(right_prop);
    right.outputs[0].m_proprietary.insert(right_prop);

    BOOST_REQUIRE(left.Merge(right));

    BOOST_REQUIRE_EQUAL(left.m_proprietary.size(), 2U);
    BOOST_REQUIRE_EQUAL(left.inputs[0].m_proprietary.size(), 2U);
    BOOST_REQUIRE_EQUAL(left.outputs[0].m_proprietary.size(), 2U);

    const auto global_it = left.m_proprietary.find(right_prop);
    BOOST_REQUIRE(global_it != left.m_proprietary.end());
    BOOST_CHECK(global_it->value == right_prop.value);

    const auto input_it = left.inputs[0].m_proprietary.find(right_prop);
    BOOST_REQUIRE(input_it != left.inputs[0].m_proprietary.end());
    BOOST_CHECK(input_it->value == right_prop.value);

    const auto output_it = left.outputs[0].m_proprietary.find(right_prop);
    BOOST_REQUIRE(output_it != left.outputs[0].m_proprietary.end());
    BOOST_CHECK(output_it->value == right_prop.value);
}

BOOST_AUTO_TEST_CASE(add_input_drops_transaction_signatures)
{
    PartiallySignedTransaction psbt{CMutableTransaction{}};
    const CTxIn txin{COutPoint{Txid::FromUint256(uint256::ONE), 0}};
    PSBTInput input;
    input.partial_sigs[CKeyID{}] = {CPubKey{}, {0x01}};
    input.m_tap_key_sig = {0x02};
    input.m_tap_script_sigs[{XOnlyPubKey{}, uint256::ONE}] = {0x03};
    input.m_p2mr_pq_sigs[{uint256::ONE, {0x04}}] = {0x05};
    input.m_p2mr_csfs_msgs[{uint256::ONE, {0x06}}] = {0x07};
    input.m_p2mr_csfs_sigs[{uint256::ONE, {0x06}}] = {0x08};
    input.m_p2mr_leaf_script = {0x51};
    input.m_p2mr_control_block = {0xc2};
    input.final_script_sig = CScript{} << 1;
    input.final_script_witness.stack.push_back({0x09});

    BOOST_REQUIRE(psbt.AddInput(txin, input));
    BOOST_REQUIRE_EQUAL(psbt.inputs.size(), 1U);
    const PSBTInput& added = psbt.inputs[0];
    BOOST_CHECK(added.partial_sigs.empty());
    BOOST_CHECK(added.m_tap_key_sig.empty());
    BOOST_CHECK(added.m_tap_script_sigs.empty());
    BOOST_CHECK(added.m_p2mr_pq_sigs.empty());
    BOOST_CHECK(added.final_script_sig.empty());
    BOOST_CHECK(added.final_script_witness.IsNull());
    // The selected leaf stays, and so does a CSFS signature: it commits to a message.
    BOOST_CHECK(!added.m_p2mr_leaf_script.empty());
    BOOST_CHECK(!added.m_p2mr_control_block.empty());
    BOOST_CHECK_EQUAL(added.m_p2mr_csfs_msgs.size(), 1U);
    BOOST_CHECK_EQUAL(added.m_p2mr_csfs_sigs.size(), 1U);
}

BOOST_AUTO_TEST_SUITE_END()
