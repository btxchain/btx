#include <swapnet/transport.h>
#include <cassert>
#include <iostream>
#include <thread>
using namespace swapnet;

// Exchange pending frames until both queues drain, as SendMessages does.
static void exchange(Transport& left, Transport& right, std::int64_t now) {
    for (unsigned round = 0; round < 8; ++round) {
        bool sent = false;
        while (auto frame = left.TakeOutbound()) {
            right.Receive(1, frame->command, frame->payload, now);
            sent = true;
        }
        while (auto frame = right.TakeOutbound()) {
            left.Receive(1, frame->command, frame->payload, now);
            sent = true;
        }
        if (!sent) return;
    }
    assert(false && "hello exchange did not drain");
}

static void test_paired_admission(bool miss_left, bool miss_right) {
    const std::string network(64, 'a');
    Transport left(network), right(network);
    left.PeerReady(1, 1000);
    right.PeerReady(1, 1000);
    const auto first_left = left.TakeOutbound();
    const auto first_right = right.TakeOutbound();
    assert(first_left && first_right);
    if (!miss_left) assert(right.Receive(1, first_left->command, first_left->payload, 1000));
    if (!miss_right) assert(left.Receive(1, first_right->command, first_right->payload, 1000));
    left.RetryHellos(5999);
    right.RetryHellos(5999);
    // No retry before five seconds. Any pending frames are handshake replies.
    if (miss_left && miss_right) {
        assert(!left.TakeOutbound() && !right.TakeOutbound());
        assert(left.GetStats().admitted == 0 && right.GetStats().admitted == 0);
    }
    exchange(left, right, 5999);
    left.RetryHellos(6000);
    right.RetryHellos(6000);
    exchange(left, right, 6000);
    assert(left.GetStats().admitted == 1);
    assert(right.GetStats().admitted == 1);
    assert(left.Send(1, "swprov", "{}"));
    assert(right.Send(1, "swprov", "{}"));
    exchange(left, right, 7000);
    const auto received_left = left.TakeInbound();
    const auto received_right = right.TakeInbound();
    assert(received_left && received_left->command == "swprov");
    assert(received_right && received_right->command == "swprov");
    // Established peers do not restart discovery or create a hello loop.
    assert(!left.Receive(1, "swhello", "2:" + network, 12000));
    assert(!right.Receive(1, "swhello", "2:" + network, 12000));
    left.RetryHellos(12000);
    right.RetryHellos(12000);
    assert(!left.TakeOutbound() && !right.TakeOutbound());
}

static void test_hello_with_full_queue() {
    const std::string network(64, 'a');
    Transport transport(network);
    transport.PeerReady(1, 1000);
    transport.TakeOutbound();
    for (int id = 2; id <= 33; ++id) {
        transport.PeerReady(id, 1000);
        assert(transport.Receive(id, "swhello", "2:" + network, 1000));
    }
    while (transport.TakeOutbound()) {}
    for (int id = 2; id <= 33; ++id) {
        for (int n = 0; n < 32; ++n) assert(transport.Send(id, "swprov", "{}"));
    }
    assert(transport.GetStats().outbound == Transport::MAX_OUTBOUND);
    assert(!transport.Receive(1, "swhello", "2:" + network, 2000));
    assert(transport.GetStats().admitted == 32);
    assert(transport.TakeOutbound());
    assert(transport.Receive(1, "swhello", "2:" + network, 3000));
    assert(transport.GetStats().admitted == 33);
    assert(transport.GetStats().outbound == Transport::MAX_OUTBOUND);
    const auto reply = transport.TakeOutboundForPeer(1);
    assert(reply && reply->command == "swhello");
}

// A node drops a frame that exceeds the allowance of its sender and does not say so.
// The sender keeps the same account, so a burst arrives complete.
static void test_burst_arrives_complete() {
    const std::string network(64, 'a');
    Transport sender(network), receiver(network);
    sender.PeerReady(1, 1000);
    receiver.PeerReady(1, 1000);
    exchange(sender, receiver, 1000);
    assert(sender.GetStats().admitted == 1 && receiver.GetStats().admitted == 1);
    const auto rejected = receiver.GetStats().rejected;
    // Twelve provider records of 13 KiB each, then one frame of a running swap.
    for (int n = 0; n < 12; ++n) assert(sender.Send(1, "swprov", std::string(13 * 1024, 'x')));
    assert(sender.Send(1, "swterms", "{}"));
    unsigned records = 0;
    bool first = true;
    for (std::int64_t now = 2000; now <= 70000; now += 100) {
        while (auto frame = sender.TakeOutboundForPeer(1, now)) {
            assert(receiver.Receive(1, frame->command, frame->payload, now));
            // The frame of the swap does not wait behind the provider records.
            assert(first == (frame->command == "swterms"));
            first = false;
            records += frame->command == "swprov";
        }
        while (receiver.TakeInbound()) {}
    }
    assert(records == 12);
    assert(receiver.GetStats().rejected == rejected);
    assert(sender.GetStats().outbound == 0);
}

// Discovery does not use up the allowance that the frames of a swap need.
static void test_discovery_leaves_a_share_for_a_swap() {
    const std::string network(64, 'a');
    Transport transport(network);
    transport.PeerReady(1, 1000);
    assert(transport.Receive(1, "swhello", "2:" + network, 1000));
    while (transport.TakeOutbound()) {}
    for (int n = 0; n < 12; ++n) assert(transport.Send(1, "swprov", std::string(13 * 1024, 'x')));
    while (transport.TakeOutboundForPeer(1, 2000)) {}
    assert(transport.GetStats().outbound > 0);
    for (int n = 0; n < 2; ++n) {
        assert(transport.Send(1, "swquote", std::string(26 * 1024, 'x')));
        const auto frame = transport.TakeOutboundForPeer(1, 2000);
        assert(frame && frame->command == "swquote");
    }
    // The largest discovery frame still fits.
    Transport large(network);
    large.PeerReady(1, 1000);
    assert(large.Receive(1, "swhello", "2:" + network, 1000));
    while (large.TakeOutbound()) {}
    assert(large.Send(1, "swopage", std::string(Transport::MAX_FRAME, 'x')));
    assert(large.TakeOutboundForPeer(1, 2000));
}

// The peer waits only 30 seconds for an offer page. The page passes other discovery.
static void test_offer_page_arrives_in_time() {
    const std::string network(64, 'a');
    Transport transport(network);
    transport.PeerReady(1, 1000);
    assert(transport.Receive(1, "swhello", "2:" + network, 1000));
    while (transport.TakeOutbound()) {}
    for (int n = 0; n < 15; ++n) assert(transport.Send(1, "swoffer", std::string(13 * 1024, 'x')));
    while (transport.TakeOutboundForPeer(1, 2000)) {}
    assert(transport.GetStats().outbound > 10);
    assert(transport.Send(1, "swopage", std::string(60000, 'x')));
    bool arrived = false;
    for (std::int64_t now = 2000; !arrived && now < 32000; now += 100) {
        while (auto frame = transport.TakeOutboundForPeer(1, now)) arrived |= frame->command == "swopage";
    }
    assert(arrived);
}

// Waiting provider records leave room for the frames of a swap.
static void test_waiting_records_leave_room_for_a_swap() {
    const std::string network(64, 'a');
    Transport transport(network);
    transport.PeerReady(1, 1000);
    assert(transport.Receive(1, "swhello", "2:" + network, 1000));
    while (transport.TakeOutbound()) {}
    for (int n = 0; n < 32; ++n) assert(transport.Send(1, "swprov", "{}"));
    assert(!transport.Send(1, "swprov", "{}"));
    assert(transport.Send(1, "swquote", "{}"));
    const auto frame = transport.TakeOutboundForPeer(1, 2000);
    assert(frame && frame->command == "swquote");
}

// The shared core budget serves every SwapNet peer and every outbound frame.
// Frames a peer sends past its own rate must not spend it.
static void test_flooding_peer_leaves_shared_budget() {
    const std::string network(64, 'a');
    btx::p2p::AuthoritativeCore().Start(network);
    Transport transport(network);
    for (PeerId id : {1, 2}) {
        transport.PeerReady(id, 1000);
        assert(transport.Receive(id, "swhello", "2:" + network, 1000));
    }
    while (transport.TakeOutbound()) {}
    const std::string frame(Transport::MAX_FRAME, 'x');
    // Four MiB of frames at one instant: peer 1's own rate admits one of them.
    for (int n = 0; n < 64; ++n) transport.Receive(1, "swprov", frame, 1000);
    assert(transport.GetStats().inbound == 1);
    assert(transport.Receive(2, "swprov", frame, 1000));
    assert(transport.Send(2, "swprov", frame));
}

static void test_full_peer_queue_leaves_shared_budget() {
    const std::string network(64, 'a');
    btx::p2p::AuthoritativeCore().Start(network);
    Transport transport(network);
    for (PeerId id : {3, 4}) {
        transport.PeerReady(id, 1000);
        assert(transport.Receive(id, "swhello", "2:" + network, 1000));
    }
    while (transport.TakeOutbound()) {}
    // Fill peer 3's outbound queue with small frames.
    for (int n = 0; n < 32; ++n) assert(transport.Send(3, "swprov", "{}"));
    const std::string frame(Transport::MAX_FRAME, 'x');
    // Four MiB more for peer 3 at one instant: its full queue refuses every frame.
    for (int n = 0; n < 64; ++n) assert(!transport.Send(3, "swprov", frame));
    // The refused frames did not spend the node-wide budget.
    assert(transport.Send(4, "swprov", frame));
    assert(transport.Receive(4, "swprov", frame, 1000));
}

int main() {
    const std::string network(64,'a');Transport t(network);
    assert(t.GetStats().enabled);t.PeerReady(1,1000);
    assert(t.TakeOutbound()->payload=="2:"+network);
    t.RetryHellos(2000);assert(!t.TakeOutbound());
    t.RetryHellos(7000);assert(t.TakeOutbound()->command=="swhello");
    assert(!t.Receive(1,"swprov","{}",1000));
    assert(!t.Receive(1,"swhello","2:"+std::string(64,'b'),1000));
    assert(!t.Receive(99,"swhello","2:"+network,1000));
    assert(!t.TakeOutbound());
    assert(t.Receive(1,"swhello","2:"+network,2000));
    assert(!t.Receive(1,"swhello","2:"+network,3000));
    assert(t.Receive(1,"swprov","{}",4000));
    assert(t.TakeInbound()->command=="swprov");
    assert(t.TakeOutboundForPeer(1)->command=="swhello");
    assert(t.Send(1,"swdir","{}"));
    assert(t.TakeOutboundForPeer(1)->command=="swdir");
    assert(t.Receive(1,"swdget","{}",4500));
    assert(t.TakeInbound()->command=="swdget");
    assert(!t.Send(1,"swunknown","{}"));
    assert(!t.Receive(1,"swprov",std::string(65537,'x'),5000));
    const auto rej_before=t.GetStats().rejected;
    const auto in_before=t.GetStats().inbound;
    const auto out_before=t.GetStats().outbound;
    assert(!t.Receive(1,"swprov",std::string("{\0}",3),5000));
    assert(t.GetStats().rejected==rej_before+1&&t.GetStats().inbound==in_before);
    assert(!t.Send(1,"swprov",std::string("{\0}",3)));
    assert(t.GetStats().outbound==out_before);
    assert(!t.Receive(1,"walletpass","{}",5000));
    for(int i=0;i<500;++i)t.Receive(1,"swrfq","{}",6000);
    assert(t.GetStats().inbound<=16);assert(t.GetStats().rejected>0);
    std::thread a([&](){for(int i=0;i<1000;++i)t.Send(1,"swquote","{}");});
    std::thread b([&](){for(int i=0;i<1000;++i)t.GetStats();});a.join();b.join();
    assert(t.GetStats().outbound<=Transport::MAX_QUEUE);
    t.PeerClosed(1);assert(t.GetStats().peers==0&&t.GetStats().inbound==0&&t.GetStats().outbound==0);
    for(int i=0;i<1000;++i)t.PeerReady(i,10000);
    assert(t.GetStats().peers==Transport::MAX_PEERS);
    t.SetEnabled(false);assert(!t.GetStats().enabled&&t.GetStats().peers==0);
    t.PeerReady(1001,20000);assert(t.GetStats().peers==0);
    test_paired_admission(false, false);
    test_paired_admission(true, false);
    test_paired_admission(false, true);
    test_paired_admission(true, true);
    test_hello_with_full_queue();
    test_burst_arrives_complete();
    test_discovery_leaves_a_share_for_a_swap();
    test_offer_page_arrives_in_time();
    test_waiting_records_leave_room_for_a_swap();
    // Starts the process-wide core, which has no Stop(): keep it last.
    test_flooding_peer_leaves_shared_budget();
    assert(btx::p2p::AuthoritativeCore().Status(btx::p2p::Service::SwapNet).sessions == 0);
    test_full_peer_queue_leaves_shared_budget();
    assert(btx::p2p::AuthoritativeCore().Status(btx::p2p::Service::SwapNet).sessions == 0);
    std::cout<<"transport: all assertions passed\n";
}
