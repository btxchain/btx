// Copyright (c) 2026 The BTX developers. MIT license.
#include <net.h>
#include <swapnet/node.h>

#include <boost/test/unit_test.hpp>

#include <vector>

BOOST_AUTO_TEST_SUITE(swapnet_directory_dial_tests)

// A directory record from any peer names the endpoint SwapNet dials with
// addnode onetry. Those manual connections are never discouraged and take no
// outbound slot, so the dial stops at the addnode limit.
BOOST_AUTO_TEST_CASE(directory_dial_stops_at_the_manual_connection_limit)
{
    std::vector<CNodeStats> peers;
    const auto add = [&](ConnectionType type) {
        CNodeStats stats{};
        stats.m_conn_type = type;
        peers.push_back(stats);
    };
    BOOST_CHECK(swapnet::DirectoryDialAllowed(peers));
    // Other connection types do not count, however many there are.
    for (int i = 0; i < 40; ++i) {
        add(ConnectionType::INBOUND);
        add(ConnectionType::OUTBOUND_FULL_RELAY);
        add(ConnectionType::BLOCK_RELAY);
    }
    for (int i = 0; i < MAX_ADDNODE_CONNECTIONS - 1; ++i) add(ConnectionType::MANUAL);
    BOOST_CHECK(swapnet::DirectoryDialAllowed(peers));
    add(ConnectionType::MANUAL);
    BOOST_CHECK(!swapnet::DirectoryDialAllowed(peers));
    add(ConnectionType::MANUAL);
    BOOST_CHECK(!swapnet::DirectoryDialAllowed(peers));
}

BOOST_AUTO_TEST_SUITE_END()
