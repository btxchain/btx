// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// These cases link the production scheduler and live admission wrapper. Define
// BTX_UPLOAD_RETENTION_STANDALONE to run them without a daemon, Boost or crypto.

#include <modelnet/types.h>
#include <modelnet/upload_admission.h>
#include <modelnet/upload_scheduler_drr.h>

#include <atomic>
#include <exception>
#include <iostream>
#include <limits>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef BTX_UPLOAD_RETENTION_STANDALONE
#include <boost/test/unit_test.hpp>
#endif

namespace {
using namespace modelnet;

void Require(bool ok, const char* condition, int line)
{
    if (!ok) throw std::runtime_error("line " + std::to_string(line) + ": " + condition);
}
#define RETENTION_REQUIRE(condition) Require((condition), #condition, __LINE__)

struct RuntimeTestState {
    ModelUploadState previous{GetModelUploadState()};
    std::vector<uint64_t> ids;
    RuntimeTestState()
    {
        RETENTION_REQUIRE(previous.active == 0 && previous.ready == 0);
        RETENTION_REQUIRE(previous.tracked_peer_keys == 0);
        SetModelUploadPolicy(4, 16);
    }
    ~RuntimeTestState()
    {
        for (uint64_t id : ids) ReleaseModelUpload(id);
        SetModelUploadPolicy(previous.admission.slots, previous.admission.max_slots);
    }
    uint64_t Admit(const std::string& id, const std::string& ng, uint64_t bytes = 1000)
    {
        std::string err;
        uint64_t request_id = 0;
        if (!TryAdmitModelUpload(id, ng, bytes, request_id, err)) throw std::runtime_error(err);
        ids.push_back(request_id);
        RETENTION_REQUIRE(request_id != 0);
        return request_id;
    }
};

uint64_t Enqueue(UploadSchedulerDrr& scheduler, std::string id, std::string ng, uint64_t bytes = 1000)
{
    DrrUploadRequest request;
    request.identity = std::move(id);
    request.netgroup = std::move(ng);
    request.bytes = bytes;
    uint64_t rid = 0;
    std::string err;
    RETENTION_REQUIRE(scheduler.Enqueue(request, rid, err));
    return rid;
}

void IdleChurn()
{
    RuntimeTestState test;
    const auto before = GetModelUploadState();
    std::vector<uint64_t> held;
    for (int i = 0; i < 4; ++i) held.push_back(test.Admit("held" + std::to_string(i), "ng" + std::to_string(i)));
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 16);
    for (int i = 0; i < 10000; ++i) {
        uint64_t id = 999;
        std::string err;
        RETENTION_REQUIRE(!TryAdmitModelUpload("refused" + std::to_string(i), "ng-r" + std::to_string(i), PIECE_SIZE, id, err));
        RETENTION_REQUIRE(id == 0 && !err.empty());
        RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 16);
    }
    for (uint64_t id : held) ReleaseModelUpload(id);
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 0);
    uint64_t bytes = 4000;
    for (int i = 0; i < 10000; ++i) {
        const uint64_t n = i % 2 ? PIECE_SIZE : 1000;
        const uint64_t id = test.Admit("served" + std::to_string(i), "ng-s" + std::to_string(i), n);
        bytes += n;
        RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 4);
        ReleaseModelUpload(id);
        RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 0);
    }
    const auto after = GetModelUploadState();
    RETENTION_REQUIRE(after.active == 0 && after.ready == 0);
    RETENTION_REQUIRE(after.admitted_requests - before.admitted_requests == 10004);
    RETENTION_REQUIRE(after.admitted_bytes - before.admitted_bytes == bytes);
}

void SharedQueuedAndActiveKeys()
{
    DrrConfig cfg;
    cfg.admission.slots = 3;
    cfg.admission.per_identity = 2;
    cfg.admission.per_netgroup = 2;
    UploadSchedulerDrr scheduler(cfg);
    const auto a = Enqueue(scheduler, "shared-id", "shared-ng");
    const auto b = Enqueue(scheduler, "shared-id", "other-ng");
    const auto c = Enqueue(scheduler, "other-id", "shared-ng");
    scheduler.RunEpoch();
    DrrSelection selected;
    for (int i = 0; i < 3; ++i) RETENTION_REQUIRE(scheduler.Select(selected));
    const auto waiting = Enqueue(scheduler, "shared-id", "shared-ng");
    scheduler.RunEpoch();
    RETENTION_REQUIRE(!scheduler.Select(selected));
    scheduler.ReleaseAndForgetIdlePeer(a);
    RETENTION_REQUIRE(scheduler.Active() == 2);
    RETENTION_REQUIRE(scheduler.IdentityActive("shared-id") == 1);
    RETENTION_REQUIRE(scheduler.NetgroupActive("shared-ng") == 1);
    const auto keys = scheduler.TrackedPeerKeys();
    scheduler.ReleaseAndForgetIdlePeer(a); // duplicate completion cannot free another slot
    RETENTION_REQUIRE(scheduler.TrackedPeerKeys() == keys && scheduler.Active() == 2);
    scheduler.ReleaseAndForgetIdlePeer(b);
    scheduler.ReleaseAndForgetIdlePeer(c);
    RETENTION_REQUIRE(scheduler.Active() == 0 && scheduler.Ready() == 1);
    // A waiting request still needs the credit attached to both shared keys.
    RETENTION_REQUIRE(scheduler.IdentityDeficit("shared-id") >= cfg.quantum_bytes);
    RETENTION_REQUIRE(scheduler.NetgroupDeficit("shared-ng") >= cfg.quantum_bytes);
    RETENTION_REQUIRE(scheduler.Select(selected) && selected.request_id == waiting);
    scheduler.ReleaseAndForgetIdlePeer(waiting);
    RETENTION_REQUIRE(scheduler.TrackedPeerKeys() == 0 && scheduler.Active() == 0);
}

void RefusedSharedIdentity()
{
    RuntimeTestState test;
    const auto a = test.Admit("shared", "ng-a");
    const auto b = test.Admit("shared", "ng-b");
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 6);
    for (int i = 0; i < 1000; ++i) {
        std::string err;
        uint64_t id = 0;
        RETENTION_REQUIRE(!TryAdmitModelUpload("shared", "refused-ng" + std::to_string(i), 1000, id, err));
        RETENTION_REQUIRE(err == "per-identity");
        RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 6);
    }
    ReleaseModelUpload(a);
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 4);
    ReleaseModelUpload(b);
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 0);
}

void GenericReleaseKeepsCredit()
{
    UploadSchedulerDrr scheduler;
    const auto id = Enqueue(scheduler, "regular", "group");
    scheduler.RunEpoch();
    DrrSelection selected;
    RETENTION_REQUIRE(scheduler.Select(selected));
    std::string err;
    RETENTION_REQUIRE(scheduler.NoteAcceptedWork(id, 1000, err));
    const auto credit = scheduler.IdentityDeficit("regular");
    RETENTION_REQUIRE(credit == kDrrQuantumBytes - 1000);
    scheduler.Release(id);
    RETENTION_REQUIRE(scheduler.IdentityDeficit("regular") == credit);
    RETENTION_REQUIRE(scheduler.NetgroupDeficit("group") == credit);
    const auto next = Enqueue(scheduler, "regular", "group");
    RETENTION_REQUIRE(!scheduler.Select(selected));
    scheduler.RunEpoch();
    RETENTION_REQUIRE(scheduler.Select(selected) && selected.request_id == next);
    scheduler.ReleaseAndForgetIdlePeer(next);
    RETENTION_REQUIRE(scheduler.TrackedPeerKeys() == 0);
}

void RuntimeFairnessMatchesLegacyRelease()
{
    // Identical fixed input stream, one scheduler with old Release, the other
    // with runtime cleanup. Admissions, order, class credit and accounting
    // must match even with shared identities, netgroups and partial pieces.
    UploadSchedulerDrr reference, bounded;
    std::vector<std::pair<uint64_t, uint64_t>> active;
    uint64_t random = 0x9ad71e;
    auto next = [&] { random = random * 6364136223846793005ULL + 1442695040888963407ULL; return random; };
    for (int step = 0; step < 20000; ++step) {
        if (!active.empty() && next() % 3 == 0) {
            const size_t i = next() % active.size();
            reference.Release(active[i].first);
            bounded.ReleaseAndForgetIdlePeer(active[i].second);
            active.erase(active.begin() + static_cast<std::ptrdiff_t>(i));
        } else {
            const auto id = "id-" + std::to_string(next() % 37);
            const auto ng = "ng-" + std::to_string(next() % 9);
            const uint64_t bytes = next() % 2 ? 1000 : PIECE_SIZE;
            const auto a = Enqueue(reference, id, ng, bytes);
            const auto b = Enqueue(bounded, id, ng, bytes);
            reference.RunEpoch();
            bounded.RunEpoch();
            DrrSelection sa, sb;
            const bool accepted = reference.Select(sa);
            RETENTION_REQUIRE(accepted == bounded.Select(sb));
            if (accepted) {
                RETENTION_REQUIRE(sa.identity == sb.identity && sa.netgroup == sb.netgroup);
                std::string err;
                RETENTION_REQUIRE(reference.NoteAcceptedWork(a, bytes, err));
                RETENTION_REQUIRE(bounded.NoteAcceptedWork(b, bytes, err));
                active.emplace_back(a, b);
            } else {
                RETENTION_REQUIRE(sa.reason == sb.reason);
                reference.Release(a);
                bounded.ReleaseAndForgetIdlePeer(b);
            }
        }
        RETENTION_REQUIRE(reference.Active() == bounded.Active());
        RETENTION_REQUIRE(reference.ClassDeficit(UploadClass::NORMAL) == bounded.ClassDeficit(UploadClass::NORMAL));
        RETENTION_REQUIRE(reference.AccountedBytes(HostAccountingClass::NATIVE_P2P) == bounded.AccountedBytes(HostAccountingClass::NATIVE_P2P));
        RETENTION_REQUIRE(bounded.TrackedPeerKeys() <= 4 * static_cast<size_t>(bounded.Active()));
    }
    for (const auto& ids : active) {
        reference.Release(ids.first);
        bounded.ReleaseAndForgetIdlePeer(ids.second);
    }
    RETENTION_REQUIRE(bounded.TrackedPeerKeys() == 0);
    RETENTION_REQUIRE(reference.TrackedPeerKeys() > 0); // regression witness
}

void LivePolicyDoesNotResetWork()
{
    RuntimeTestState test;
    const auto a = test.Admit("a", "a");
    const auto b = test.Admit("b", "b");
    const auto c = test.Admit("c", "c");
    const auto before = GetModelUploadState();
    const auto lowered = SetModelUploadPolicy(1, 1);
    RETENTION_REQUIRE(lowered.active == 3 && lowered.tracked_peer_keys == 12);
    RETENTION_REQUIRE(lowered.admission.slots == 1 && lowered.admission.max_slots == 1);
    RETENTION_REQUIRE(lowered.admitted_requests == before.admitted_requests && lowered.admitted_bytes == before.admitted_bytes);
    std::string err;
    uint64_t refused = 99;
    RETENTION_REQUIRE(!TryAdmitModelUpload("new", "new", 1, refused, err) && refused == 0);
    ReleaseModelUpload(a);
    ReleaseModelUpload(a);
    RETENTION_REQUIRE(GetModelUploadState().active == 2);
    ReleaseModelUpload(b);
    RETENTION_REQUIRE(!TryAdmitModelUpload("new", "new", 1, refused, err));
    ReleaseModelUpload(c);
    const auto fresh = test.Admit("new", "new");
    RETENTION_REQUIRE(fresh > c && fresh != a && fresh != b);
    ReleaseModelUpload(a);
    ReleaseModelUpload(std::numeric_limits<uint64_t>::max());
    RETENTION_REQUIRE(GetModelUploadState().active == 1);
    const auto raised = SetModelUploadPolicy(4, 16);
    RETENTION_REQUIRE(raised.active == 1 && raised.tracked_peer_keys == 4);
    ReleaseModelUpload(fresh);
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 0);
}

void LeaseLifetimeAndExceptions()
{
    RuntimeTestState test;
    SetModelUploadPolicy(1, 1);
    std::string err;
    auto first = ModelUploadLease::Acquire("socket", "group", 1000, err);
    RETENTION_REQUIRE(static_cast<bool>(first));
    auto copy = first;
    first.reset();
    RETENTION_REQUIRE(GetModelUploadState().active == 1);
    auto refused = ModelUploadLease::Acquire("another", "another", 1000, err);
    RETENTION_REQUIRE(!refused && ModelUploadTrackedPeerKeys() == 4);
    copy.reset();
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 0);
    try {
        auto send = ModelUploadLease::Acquire("socket", "group", 1000, err);
        RETENTION_REQUIRE(static_cast<bool>(send));
        throw std::runtime_error("simulated send cancellation");
    } catch (const std::runtime_error& e) {
        RETENTION_REQUIRE(std::string(e.what()) == "simulated send cancellation");
    }
    RETENTION_REQUIRE(GetModelUploadState().active == 0 && ModelUploadTrackedPeerKeys() == 0);
}

void WholeFileSizedAdmission()
{
    RuntimeTestState test;
    std::string err;
    const auto before = GetModelUploadState();
    // Eligibility is based on quantum credit; a 64 MiB stream must not become
    // permanently inadmissible merely because it exceeds the deficit cap.
    auto file = ModelUploadLease::Acquire("file-peer", "file-ng", 64ULL << 20, err);
    RETENTION_REQUIRE(static_cast<bool>(file));
    const auto admitted = GetModelUploadState();
    RETENTION_REQUIRE(admitted.active == 1);
    RETENTION_REQUIRE(admitted.admitted_bytes - before.admitted_bytes == (64ULL << 20));
    file.reset();
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == 0);
}

void LiveBoundsAndPartialPolicy()
{
    RuntimeTestState test;
    auto state = SetModelUploadPolicy(-1, -9);
    RETENTION_REQUIRE(state.admission.slots == 1 && state.admission.max_slots == 1);
    state = SetModelUploadPolicy(9, 8);
    RETENTION_REQUIRE(state.admission.slots == 8 && state.admission.max_slots == 8);
    state = SetModelUploadPolicy(std::nullopt, 3);
    RETENTION_REQUIRE(state.admission.slots == 3 && state.admission.max_slots == 3);
    state = SetModelUploadPolicy(2, std::nullopt);
    RETENTION_REQUIRE(state.admission.slots == 2 && state.admission.max_slots == 3);
    state = SetModelUploadPolicy(std::numeric_limits<int>::max(), std::numeric_limits<int>::max());
    RETENTION_REQUIRE(state.admission.slots == MODEL_UPLOAD_MAX_SLOTS);
    std::string err;
    uint64_t id = 99;
    RETENTION_REQUIRE(!TryAdmitModelUpload(std::string(MODEL_UPLOAD_MAX_PEER_KEY_BYTES + 1, 'x'), "g", 1000, id, err));
    RETENTION_REQUIRE(id == 0 && ModelUploadTrackedPeerKeys() == 0);
    RETENTION_REQUIRE(!TryAdmitModelUpload("i", std::string(MODEL_UPLOAD_MAX_PEER_KEY_BYTES + 1, 'x'), 1000, id, err));
    const auto boundary = test.Admit(std::string(MODEL_UPLOAD_MAX_PEER_KEY_BYTES, 'i'), std::string(MODEL_UPLOAD_MAX_PEER_KEY_BYTES, 'g'), 0);
    RETENTION_REQUIRE(GetModelUploadState().admitted_bytes - state.admitted_bytes == PIECE_SIZE);
    ReleaseModelUpload(boundary);
}

void HardSlotBound()
{
    RuntimeTestState test;
    SetModelUploadPolicy(std::numeric_limits<int>::max(), std::numeric_limits<int>::max());
    for (int i = 0; i < MODEL_UPLOAD_MAX_SLOTS; ++i) test.Admit("max-id" + std::to_string(i), "max-ng" + std::to_string(i));
    const auto state = GetModelUploadState();
    RETENTION_REQUIRE(state.active == MODEL_UPLOAD_MAX_SLOTS);
    RETENTION_REQUIRE(state.tracked_peer_keys == 4 * static_cast<size_t>(MODEL_UPLOAD_MAX_SLOTS));
    uint64_t id = 0;
    std::string err;
    RETENTION_REQUIRE(!TryAdmitModelUpload("one-too-many", "one-too-many", 1000, id, err));
    RETENTION_REQUIRE(ModelUploadTrackedPeerKeys() == state.tracked_peer_keys);
}

void ConcurrentChurnAndPolicyChanges()
{
    RuntimeTestState test;
    const auto before = GetModelUploadState();
    std::atomic<int> failures{0};
    std::atomic<uint64_t> accepted{0};
    std::mutex seen_mutex;
    std::set<uint64_t> seen;
    std::vector<std::thread> workers;
    for (int thread = 0; thread < 8; ++thread) {
        workers.emplace_back([&, thread] {
            for (int i = 0; i < 2000; ++i) {
                const std::string peer = "worker-" + std::to_string(thread) + "-" + std::to_string(i);
                const std::string ng = "group-" + std::to_string(i % 7);
                std::string err;
                uint64_t id = 0;
                if (TryAdmitModelUpload(peer, ng, 1000, id, err)) {
                    ++accepted;
                    {
                        std::lock_guard<std::mutex> lock(seen_mutex);
                        if (!seen.insert(id).second) ++failures;
                    }
                    std::this_thread::yield();
                    ReleaseModelUpload(id);
                    if (i % 7 == 0) ReleaseModelUpload(id);
                } else if (id != 0 || err.empty()) {
                    ++failures;
                }
                const auto state = GetModelUploadState();
                if (state.active > 4 || state.ready != 0 || state.tracked_peer_keys > 4 * static_cast<size_t>(state.active)) ++failures;
            }
        });
    }
    workers.emplace_back([&] {
        for (int i = 0; i < 4000; ++i) {
            const auto state = SetModelUploadPolicy(1 + i % 4, 16);
            if (state.active > 4) ++failures;
            std::this_thread::yield();
        }
    });
    for (auto& worker : workers) worker.join();
    const auto after = GetModelUploadState();
    RETENTION_REQUIRE(failures == 0 && accepted > 0);
    RETENTION_REQUIRE(after.active == 0 && after.ready == 0 && after.tracked_peer_keys == 0);
    RETENTION_REQUIRE(after.admitted_requests - before.admitted_requests == accepted);
    RETENTION_REQUIRE(after.admitted_bytes - before.admitted_bytes == accepted * 1000);
}

} // namespace

#ifdef BTX_UPLOAD_RETENTION_STANDALONE
int main()
{
    const std::pair<const char*, void (*)()> cases[]{
        {"idle_churn_10000_refused_10000_completed", IdleChurn},
        {"shared_queued_and_active_keys", SharedQueuedAndActiveKeys},
        {"refused_shared_identity", RefusedSharedIdentity},
        {"generic_release_keeps_credit", GenericReleaseKeepsCredit},
        {"runtime_fairness_20000_steps", RuntimeFairnessMatchesLegacyRelease},
        {"live_policy_does_not_reset_work", LivePolicyDoesNotResetWork},
        {"lease_lifetime_and_exceptions", LeaseLifetimeAndExceptions},
        {"whole_file_sized_admission", WholeFileSizedAdmission},
        {"live_bounds_and_partial_policy", LiveBoundsAndPartialPolicy},
        {"hard_slot_bound", HardSlotBound},
        {"concurrent_churn_16000_requests_and_4000_policy_changes", ConcurrentChurnAndPolicyChanges},
    };
    for (const auto& test : cases) {
        try {
            test.second();
            std::cout << "PASS " << test.first << '\n';
        } catch (const std::exception& e) {
            std::cerr << "FAIL " << test.first << ": " << e.what() << '\n';
            return 1;
        }
    }
    std::cout << "11 production scheduler/admission cases passed\n";
    return 0;
}
#else
BOOST_AUTO_TEST_SUITE(modelnet_upload_retention_tests)
BOOST_AUTO_TEST_CASE(idle_churn) { IdleChurn(); }
BOOST_AUTO_TEST_CASE(shared_queued_and_active_keys) { SharedQueuedAndActiveKeys(); }
BOOST_AUTO_TEST_CASE(refused_shared_identity) { RefusedSharedIdentity(); }
BOOST_AUTO_TEST_CASE(generic_release_keeps_credit) { GenericReleaseKeepsCredit(); }
BOOST_AUTO_TEST_CASE(runtime_fairness) { RuntimeFairnessMatchesLegacyRelease(); }
BOOST_AUTO_TEST_CASE(live_policy_does_not_reset_work) { LivePolicyDoesNotResetWork(); }
BOOST_AUTO_TEST_CASE(lease_lifetime_and_exceptions) { LeaseLifetimeAndExceptions(); }
BOOST_AUTO_TEST_CASE(whole_file_sized_admission) { WholeFileSizedAdmission(); }
BOOST_AUTO_TEST_CASE(live_bounds_and_partial_policy) { LiveBoundsAndPartialPolicy(); }
BOOST_AUTO_TEST_CASE(hard_slot_bound) { HardSlotBound(); }
BOOST_AUTO_TEST_CASE(concurrent_churn_and_policy_changes) { ConcurrentChurnAndPolicyChanges(); }
BOOST_AUTO_TEST_SUITE_END()
#endif
