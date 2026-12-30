// Copyright (c) 2026 The BTX developers. MIT software license.
// Native threads, CryptoCore, and journal tests; delivery is in-process.
#include <computenet/transport.h>
#include <commercial/book.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <thread>
#ifndef _WIN32
#include <unistd.h>
#endif

namespace cn = computenet;
namespace cc = btx::cryptocore;
namespace p2p = btx::p2p;
namespace {
int checks{0};
void Check(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); ++checks; }
template<class Predicate> void WaitFor(Predicate&& condition, const char* message)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!condition()) {
        if (std::chrono::steady_clock::now() >= deadline) throw std::runtime_error(message);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    ++checks;
}
struct Directory {
    std::string path;
    Directory() {
#ifndef _WIN32
        auto pattern = (std::filesystem::canonical(std::filesystem::temp_directory_path()) / "btx-cn-wire-XXXXXX").string();
        auto made = mkdtemp(pattern.data()); if (!made) throw std::runtime_error("private test directory failed"); path = made;
#endif
    }
    ~Directory() { if (!path.empty()) std::filesystem::remove_all(path); }
};
cn::Id Id(unsigned char value) { cn::Id id{}; id.fill(value); return id; }
cn::Bytes Text(const std::string& text) { return {text.begin(), text.end()}; }
std::string Read(const std::filesystem::path& path) { std::ifstream file(path, std::ios::binary); return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()}; }
cn::Envelope Record(const std::shared_ptr<cn::CryptoContext>& crypto, const cc::Key& key,
                    cn::Kind kind, const cn::Id& genesis, const cn::Id& recipient,
                    cn::Fields fields, std::uint64_t now_ms, std::uint64_t sequence)
{
    cn::Envelope result; result.kind = kind; result.genesis = genesis; result.recipient = recipient;
    result.sequence = sequence; result.created_ms = now_ms; result.expires_ms = now_ms + 60'000;
    result.fields = std::move(fields); crypto->Sign(result, key); return result;
}
cn::Fields OfferFields(const cn::Policy& policy)
{
    return {{"asset", "BTX"}, {"capacity_slots", "2"}, {"egress_policy", "DENY"}, {"isolation_profile", "test-fixture"},
        {"max_active_ms", "1000"}, {"policy_digest", cn::Hex(policy.digest)}, {"price_atoms_per_hour", "3600000"},
        {"profile_id", policy.profile}, {"region", policy.region}, {"runtime_profile", policy.runtime}};
}
void CoreChecks(const std::string& directory, const cn::Id& genesis)
{
    p2p::Core core; core.Start(cn::Hex(genesis), directory + "/core");
    Check(static_cast<unsigned>(p2p::Service::SwapNet) == 1 && static_cast<unsigned>(p2p::Service::ModelNet) == 2 &&
          static_cast<unsigned>(p2p::Service::ComputeNet) == 3, "stable service identifiers");
    Check(core.Admit(p2p::Service::ComputeNet, "unenabled", "a", "CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024").empty(), "compute admission off before explicit enable");
    Check(core.EnableComputeNet(), "compute catalog enables independently");
    Check(core.Admit(p2p::Service::ComputeNet, "unproven-public", "a", "SIGNED_PUBLIC/CRYPTOCORE").empty(), "public signature marker cannot admit authenticated ComputeNet session");
    const auto compute = core.Admit(p2p::Service::ComputeNet, "compute", "a", "CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024");
    const auto swap = core.Admit(p2p::Service::SwapNet, "swap", "a", "BTX_VERSION_HANDSHAKE");
    const auto model = core.Admit(p2p::Service::ModelNet, "model", "a", "PQ1/TLS1.3/MLKEM768/MLDSA44");
    Check(!compute.empty() && !swap.empty() && !model.empty(), "service sessions independently admitted");
    Check(core.Admit(p2p::Service::ModelNet, "downgrade", "a", "SIGNED_PUBLIC/CRYPTOCORE").empty(), "ComputeNet cannot downgrade ModelNet PQ1");
    Check(!core.Charge(p2p::Service::ModelNet, compute, 1, false), "compute session cannot charge another service");
    Check(!core.Charge(p2p::Service::ComputeNet, compute, 65537, false), "compute frame budget bound");
    Check(core.Charge(p2p::Service::SwapNet, swap, 65537, false), "compute budget refusal preserves SwapNet");
    {
        // Inject monotonic timestamps, rather than sleeping for three minutes.
        // A live native BTX connection owns its ComputeNet session until close;
        // original ModelNet helper sessions retain their separate idle timeout.
        p2p::Core idle; idle.Start(cn::Hex(genesis));
        Check(idle.EnableComputeNet(), "idle-session regression setup");
        const auto clock = p2p::NowMs();
        const auto live = idle.Admit(p2p::Service::ComputeNet, "connected-compute", "a",
                                    "CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024", clock);
        const auto old_model = idle.Admit(p2p::Service::ModelNet, "idle-model", "a",
                                         "PQ1/TLS1.3/MLKEM768/MLDSA44", clock);
        Check(!live.empty() && !old_model.empty(), "idle regression services admitted");
        const auto later = idle.Admit(p2p::Service::ComputeNet, "new-compute", "b",
                                     "CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024", clock + 180001);
        Check(!later.empty() && idle.Charge(p2p::Service::ComputeNet, live, 1, false, clock + 180001),
              "new admission cannot silently evict idle connected ComputeNet peer");
        Check(!idle.Charge(p2p::Service::ModelNet, old_model, 1, false, clock + 180001),
              "original ModelNet idle expiry remains unchanged");
        idle.Close(p2p::Service::ComputeNet, live); idle.Close(p2p::Service::ComputeNet, later);
        Check(idle.Status(p2p::Service::ComputeNet).sessions == 0,
              "native connection close removes retained ComputeNet sessions");
    }
    {
        // Active-lease scaling lifts the per-peer refill rate from 16 KiB/s
        // up to 4 * 16 KiB/s without changing the 64 KiB burst or granting
        // retroactive tokens from idle past time.
        p2p::Core scaled; scaled.Start(cn::Hex(genesis));
        Check(scaled.EnableComputeNet(), "lease-scaled budget setup");
        const auto t0 = p2p::NowMs();
        const auto sid = scaled.Admit(p2p::Service::ComputeNet, "two-lease-peer", "a",
                                      "CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024", t0);
        Check(!sid.empty(), "lease-scaled peer admitted");
        Check(scaled.Charge(p2p::Service::ComputeNet, sid, 65536, true, t0), "initial 64 KiB burst consumed");
        Check(!scaled.Charge(p2p::Service::ComputeNet, sid, 29000, true, t0 + 1000),
              "single-lease peer stays capped at 16 KiB/s");
        // Refill at old rate (16 KiB/s) before raising to 2 leases: no retroactive windfall.
        scaled.SetComputePeerLeaseCount(sid, 2, t0 + 1000);
        Check(!scaled.Charge(p2p::Service::ComputeNet, sid, 29000, true, t0 + 1000),
              "raising lease count does not retroactively mint tokens");
        // After 1s at 2 leases (32 KiB/s), 29 KB (two concurrent usage streams) fits.
        Check(scaled.Charge(p2p::Service::ComputeNet, sid, 29000, true, t0 + 2000),
              "two active leases sustain 29 KB/s without starving");
        // Clamped at 4 leases (64 KiB/s max); 65536 B burst ceiling unchanged.
        scaled.SetComputePeerLeaseCount(sid, 100, t0 + 2000);
        Check(scaled.Charge(p2p::Service::ComputeNet, sid, 65536, true, t0 + 3000),
              "clamped 4-lease peer refills full 64 KiB burst in 1s");
        Check(!scaled.Charge(p2p::Service::ComputeNet, sid, 1, true, t0 + 3000),
              "burst capacity remains strictly capped at 64 KiB");
        // Dropping back to 1 lease restores 16 KiB/s.
        scaled.SetComputePeerLeaseCount(sid, 1, t0 + 3000);
        Check(!scaled.Charge(p2p::Service::ComputeNet, sid, 20000, true, t0 + 4000),
              "dropping back to 1 lease restores 16 KiB/s cap");
        Check(scaled.Charge(p2p::Service::ComputeNet, sid, 16384, true, t0 + 4000),
              "1-lease refill remains 16 KiB/s");
        scaled.Close(p2p::Service::ComputeNet, sid);
    }
    // Fixtures below test storage namespaces; signature checks use real keys later.
    Check(core.PublishVerified(p2p::Service::SwapNet, {"legacy", "legacy-signed-bytes", 1, 150}, 100), "legacy SwapNet catalog saved");
    Check(core.PublishVerified(p2p::Service::ModelNet, {"model", "model-signed-bytes", 1, 150}, 100), "legacy ModelNet catalog saved");
    Check(core.PublishVerified(p2p::Service::ComputeNet, {"compute", "compute-signed-bytes", 1, 150}, 100), "separate ComputeNet catalog saved");
    Check(core.Page(p2p::Service::ComputeNet, "", 64, 100).size() == 1 && core.Page(p2p::Service::ComputeNet, "", 65, 100).empty(), "bounded public pagination");
    Check(core.Page(p2p::Service::ComputeNet, "", 1, 151).empty(), "expired public record omitted");
    Check(!core.PublishVerified(p2p::Service::ComputeNet, {"compute", "replayed-old-sequence", 1, 200}, 151), "expired catalog high-water rejects sequence reuse");
    {
        p2p::Core replayed; replayed.Start(cn::Hex(genesis), directory + "/core");
        Check(replayed.EnableComputeNet() && replayed.Page(p2p::Service::ComputeNet, "", 1, 151).empty(), "expired catalog persists without active discovery resurrection");
        Check(!replayed.PublishVerified(p2p::Service::ComputeNet, {"compute", "restart-replay", 1, 200}, 151), "persisted high-water refuses restart replay");
    }
    core.DisableComputeNet();
    Check(!core.ComputeNetAvailable() && core.Charge(p2p::Service::SwapNet, swap, 1, true) && core.Charge(p2p::Service::ModelNet, model, 1, true), "compute disable preserves other sessions");
    const auto swap_before = Read(directory + "/core/swapnet.catalog"), model_before = Read(directory + "/core/modelnet.catalog");
    { std::ofstream corrupt(directory + "/core/computenet.catalog", std::ios::binary); corrupt << "broken compute catalog"; }
    p2p::Core restarted; restarted.Start(cn::Hex(genesis), directory + "/core");
    Check(restarted.Running() && !restarted.EnableComputeNet(), "corrupt compute storage fences only optional service");
    Check(restarted.Page(p2p::Service::SwapNet, "", 1, 100).size() == 1 && restarted.Page(p2p::Service::ModelNet, "", 1, 100).size() == 1, "legacy catalogs remain readable");
    Check(Read(directory + "/core/swapnet.catalog") == swap_before && Read(directory + "/core/modelnet.catalog") == model_before, "legacy catalog bytes preserved");
}
}

int main()
{
    try {
        Directory directory; const auto genesis = Id(0x45); CoreChecks(directory.path, genesis);
        if (!cn::PrivateTransport::Supported()) { std::cout << "NOT_RUN private route integration; core checks=" << checks << '\n'; return 77; }
        auto provider = std::make_shared<cc::Provider>(cc::Config::public_test());
        auto crypto = std::make_shared<cn::CryptoContext>(provider, true);
        auto local_key = std::make_shared<cc::Key>(crypto->GenerateIdentity()), remote_key = std::make_shared<cc::Key>(crypto->GenerateIdentity());
        auto local_kem = std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlKem1024)), remote_kem = std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlKem1024));
        const auto local_id = crypto->Identity(provider->export_public_der(*local_key)), remote_id = crypto->Identity(provider->export_public_der(*remote_key));
        const auto now_ms = cn::EpochMs();
        cn::LedgerConfig config; config.genesis = genesis; config.provider_identity = local_id; config.owner_identity = remote_id; config.journal_path = directory.path + "/ledger";
        cn::Envelope quote, remote_offer, mandate;
        {
            cn::Ledger ledger(crypto, config); cn::Policy policy; policy.hosting_enabled = true; policy.capacity_slots = 2; policy.price_atoms_per_hour = 3'600'000;
            ledger.SetPolicy(policy); policy = ledger.GetPolicy();
            const auto offer = Record(crypto, *local_key, cn::Kind::Offer, genesis, {}, OfferFields(policy), now_ms, 1); ledger.Apply(offer, now_ms);
            quote = Record(crypto, *local_key, cn::Kind::Quote, genesis, remote_id, {
                {"artifact_digest", cn::Hex(Id(1))}, {"asset", "BTX"}, {"fee_cap_atoms", "0"}, {"input_digest", cn::Hex(Id(2))},
                {"max_active_ms", "1000"}, {"max_atoms", "1000"}, {"offer_id", cn::Hex(crypto->RecordId(offer))},
                {"policy_digest", cn::Hex(policy.digest)}, {"price_atoms_per_hour", "3600000"}, {"profile_id", policy.profile},
                {"ready_deadline_ms", std::to_string(now_ms + 30'000)}, {"request_id", cn::Hex(cn::Id{})}, {"requester_identity", cn::Hex(remote_id)}, {"runtime_profile", policy.runtime}, {"slots", "1"}}, now_ms, 2);
            ledger.Apply(quote, now_ms);
            mandate = Record(crypto, *remote_key, cn::Kind::Mandate, genesis, local_id, {
                {"asset", "BTX"}, {"max_active_ms", "1000"}, {"max_atoms", "1000"}, {"provider_identity", cn::Hex(local_id)},
                {"quote_id", cn::Hex(crypto->RecordId(quote))}, {"requester_identity", cn::Hex(remote_id)}, {"revocation_epoch", "0"}, {"slots", "1"}}, now_ms, 2);
            remote_offer = Record(crypto, *remote_key, cn::Kind::Offer, genesis, {}, OfferFields(policy), now_ms, 3);
        }
        cn::ServiceConfig service_config; service_config.ledger = config;
        service_config.sign = [crypto, local_key](cn::Envelope& envelope) { crypto->Sign(envelope, *local_key); };
        auto service = std::make_shared<cn::Service>(crypto, service_config);
        auto local = std::make_shared<cn::PrivateTransport>(crypto, genesis, local_key, local_kem);
        local->Enroll({remote_id, provider->export_public_der(*remote_key), provider->export_public_der(*remote_kem), now_ms - 1000, now_ms + 120'000, 1});
        cn::PrivateTransport remote(crypto, genesis, remote_key, remote_kem);
        remote.Enroll({local_id, provider->export_public_der(*local_key), provider->export_public_der(*local_kem), now_ms - 1000, now_ms + 120'000, 1});
        cn::Mailbox remote_mailbox(crypto, genesis, remote_id, directory.path + "/remote-mailbox");
        p2p::Core core; core.Start(cn::Hex(genesis)); cn::Transport transport(service, core, local);
        transport.PeerReady(1, "legitimate"); transport.PeerReady(2, "relay");
        std::map<int, cn::Id> local_challenges;
        WaitFor([&] {
            for (int peer : {1, 2}) for (const auto& frame : transport.Drain(peer)) if (frame.command == "cnhello") {
                const std::string hello(frame.payload.begin(), frame.payload.end());
                const auto prefix = "1:" + cn::Hex(genesis) + ":" + cn::Hex(local_id) + ":";
                Check(hello.starts_with(prefix) && hello.size() == prefix.size() + 64, "exact challenge greeting framing");
                local_challenges[peer] = cn::ParseId(hello.substr(prefix.size()));
            }
            return local_challenges.size() == 2;
        }, "local connection challenges not emitted");
        const auto remote_challenge1 = Id(0x77), remote_challenge2 = Id(0x78);
        Check(local_challenges[1] != local_challenges[2], "fresh distinct per-connection challenge");
        Check(transport.Receive(1, "cnhello", Text("1:" + cn::Hex(genesis) + ":" + cn::Hex(remote_id) + ":" + cn::Hex(remote_challenge1))) &&
              transport.Receive(2, "cnhello", Text("1:" + cn::Hex(genesis) + ":" + cn::Hex(remote_id) + ":" + cn::Hex(remote_challenge2))), "public greeting queued");
        bool hello1{false}, hello2{false};
        WaitFor([&] { for (const auto& frame : transport.Drain(1)) if (frame.command == "cnget") hello1 = true;
            for (const auto& frame : transport.Drain(2)) if (frame.command == "cnget") hello2 = true; return hello1 && hello2; }, "greeting processing did not finish");
        Check(core.Status(p2p::Service::ComputeNet).sessions == 0, "public hello creates no authenticated Core session");
        Check(!transport.Receive(1, "sendtoaddress", Text("wallet injection")), "arbitrary wallet command refused");
        Check(!transport.Receive(1, "cnprivate", cn::Bytes(cn::Transport::MAX_WIRE_BYTES + 1)), "oversize transport refused before decoding");
        const auto challenge_reply = Record(crypto, *remote_key, cn::Kind::ChannelHello, genesis, local_id,
            {{"challenge", cn::Hex(local_challenges[1])}, {"local_challenge", cn::Hex(remote_challenge1)}}, now_ms, 1);
        const auto challenge_wire = remote.Seal(challenge_reply, now_ms);
        Check(transport.Receive(1, "cnprivate", challenge_wire), "fresh encrypted challenge response queued");
        WaitFor([&] { return core.Status(p2p::Service::ComputeNet).sessions == 1; }, "challenge proof did not authenticate peer");
        UniValue mailbox_request(UniValue::VOBJ); mailbox_request.pushKV("direction", "outbox");
        Check(service->Execute("listcomputenetmessages", mailbox_request, {true, {}})["records"].size() == 0,
              "public claimed identity and ephemeral proof cannot fill durable outbox");
        const auto rejected_before = transport.Status()["rejected"].getInt<std::uint64_t>();
        Check(transport.Receive(2, "cnprivate", challenge_wire), "captured challenge replay queued on different peer");
        WaitFor([&] { return transport.Status()["rejected"].getInt<std::uint64_t>() > rejected_before; }, "connection-bound proof replay was not rejected");
        Check(core.Status(p2p::Service::ComputeNet).sessions == 1, "captured private proof cannot authenticate another connection");
        Check(transport.Receive(1, "cnprivate", remote.Seal(mandate, now_ms)), "enrolled private mandate queued");
        auto record_count = [&] { return service->Execute("getcomputenetstatus", UniValue(UniValue::VOBJ), {})["records"].getInt<std::uint64_t>(); };
        WaitFor([&] { return record_count() == 3; }, "private mandate was not durably accepted");
        Check(core.Status(p2p::Service::ComputeNet).sessions == 1, "actual enrolled encrypted input admits one Core session");
        {
            // A sender cannot see a refused frame. A burst above the byte budget
            // of an authenticated connection has to wait, not disappear.
            const auto wire = remote.Seal(mandate, now_ms);
            const auto rejected = [&] { return transport.Status()["rejected"].getInt<std::uint64_t>(); };
            const auto ingress = [&] { return core.Status(p2p::Service::ComputeNet).ingress_bytes; };
            const auto refused_before = rejected(), ingress_before = ingress();
            Check(wire.size() * 7 > 65536, "burst exceeds the per-connection byte budget");
            for (int i = 0; i < 7; ++i) Check(transport.Receive(1, "cnprivate", wire), "burst frame of an authenticated peer is queued");
            WaitFor([&] { return ingress() == ingress_before + wire.size() * 7; }, "burst frame of an authenticated peer was not processed");
            Check(rejected() == refused_before, "no burst frame was refused");
            int waiting = 0; while (waiting < 20 && transport.Receive(1, "cnprivate", wire)) ++waiting;
            Check(waiting >= 7 && waiting < 20, "frames waiting for the byte budget stay bounded");
            // The queue is still full here. The quote below must not wait for all of it.
        }
        Check(transport.Receive(2, "cnoffer", cn::EncodeEnvelope(remote_offer)), "third-party signed public relay queued");
        WaitFor([&] { for (const auto& offer : service->Offers(64).records) if (offer.sender == remote_id) return true; return false; }, "public offer was not imported");
        Check(record_count() == 3, "remote public discovery cannot consume economic journal capacity");
        Check(core.Status(p2p::Service::ComputeNet).sessions == 1, "relayed public offer cannot admit a second private session");
        transport.QueueRecord(quote); bool intended{false}, misdirected{false};
        WaitFor([&] {
            for (int peer : {1, 2}) for (const auto& frame : transport.Drain(peer)) if (frame.command == "cnprivate") {
                remote.Receive(frame.payload, cn::EpochMs(), [&](const cn::Envelope& evidence, std::uint64_t received_ms) {
                    if (evidence.kind == cn::Kind::ChannelHello) {
                        Check(cn::IdField(evidence.fields, "challenge") == (peer == 1 ? remote_challenge1 : remote_challenge2) &&
                              cn::IdField(evidence.fields, "local_challenge") == local_challenges[peer], "outbound proof binds both connection challenges");
                        return cn::ApplyResult{crypto->RecordId(evidence), {}, false};
                    }
                    const auto applied = remote_mailbox.Store(evidence, false, received_ms);
                    if (evidence.kind == cn::Kind::Quote && crypto->RecordId(evidence) == crypto->RecordId(quote)) {
                        if (peer == 1) intended = true; else misdirected = true;
                    }
                    return applied;
                });
            }
            return intended || misdirected;
        }, "exact private quote response was not emitted");
        Check(intended && !misdirected, "public offer relay cannot replace authenticated private route");
        {
            // Control frames (READY) must jump ahead of queued USAGE receipts
            // and never be dropped when USAGE fills its reserved cap.
            const auto base_ms = cn::EpochMs();
            const auto l_id = Id(0x71), a_id = Id(0x72), j_id = Id(0x73), ep_id = Id(0x74);
            cn::Id prev_usage{};
            for (std::uint64_t seq = 1; seq <= 14; ++seq) {
                auto u = Record(crypto, *local_key, cn::Kind::Usage, genesis, remote_id, {
                    {"attempt_id", cn::Hex(a_id)}, {"cumulative_active_ms", std::to_string(seq * 1000)},
                    {"cumulative_charge_atoms", "0"}, {"evidence_digest", cn::Hex(Id(static_cast<unsigned char>(seq)))},
                    {"job_id", cn::Hex(j_id)}, {"lease_id", cn::Hex(l_id)}, {"meter_epoch", cn::Hex(ep_id)},
                    {"prev_receipt_id", cn::Hex(prev_usage)}, {"profile_id", "btx-cpu-matmul-v1"},
                    {"quote_id", cn::Hex(crypto->RecordId(quote))}, {"receipt_sequence", std::to_string(seq)},
                    {"window_end_ns", std::to_string(seq * 1'000'000'000ULL)},
                    {"window_start_ns", std::to_string((seq - 1) * 1'000'000'000ULL)}}, base_ms, 50 + seq);
                prev_usage = crypto->RecordId(u);
                transport.QueueRecord(u);
            }
            const auto ready = Record(crypto, *local_key, cn::Kind::Ready, genesis, remote_id, {
                {"artifact_digest", cn::Hex(Id(1))}, {"attempt_id", cn::Hex(a_id)}, {"job_id", cn::Hex(j_id)},
                {"lease_id", cn::Hex(l_id)}, {"meter_epoch", cn::Hex(ep_id)}, {"policy_digest", cn::Hex(Id(3))},
                {"profile_id", "btx-cpu-matmul-v1"}, {"quote_id", cn::Hex(crypto->RecordId(quote))},
                {"sandbox_profile", "test-fixture"}}, base_ms, 70);
            const auto ready_id = crypto->RecordId(ready);
            // Let the pump move queued usage frames before queuing READY, then
            // verify READY still drains ahead of waiting usage frames.
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            transport.QueueRecord(ready);
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            std::optional<cn::Kind> first_kind;
            cn::Id first_id{};
            WaitFor([&] {
                for (const auto& frame : transport.Drain(1, 1)) {
                    if (frame.command != "cnprivate") continue;
                    remote.Receive(frame.payload, cn::EpochMs(), [&](const cn::Envelope& ev, std::uint64_t) {
                        first_kind = ev.kind;
                        first_id = crypto->RecordId(ev);
                        return cn::ApplyResult{first_id, {}, false};
                    });
                }
                return first_kind.has_value();
            }, "READY control frame did not drain ahead of queued USAGE receipts");
            Check(*first_kind == cn::Kind::Ready && first_id == ready_id,
                  "READY control frame must drain before queued USAGE receipts");
        }
        {
            // Incoming provider records must answer this identity's own outbox:
            // a quote its QuoteRequest, a lease record its Reservation.
            const cn::Caller owner{true, {}};
            service->SetDirectedEmitter([](std::int64_t, const cn::Envelope&) { return false; });
            auto inbox_has = [&](const cn::Envelope& envelope) {
                const auto page = service->Execute("listcomputenetmessages", [] { UniValue r(UniValue::VOBJ); r.pushKV("direction", "inbox"); r.pushKV("limit", 64); return r; }(), owner);
                for (const auto& item : page["records"].getValues()) if (item["record_id"].get_str() == cn::Hex(crypto->RecordId(envelope))) return true;
                return false;
            };
            auto send = [&](const cn::Envelope& envelope) {
                UniValue r(UniValue::VOBJ); r.pushKV("envelope_hex", cn::Hex(cn::EncodeEnvelope(envelope))); r.pushKV("peer_id", 0);
                service->Execute("sendcomputenetrecord", r, owner);
            };
            auto refused = [&](const cn::Envelope& envelope) {
                try { service->ImportPrivate(envelope); } catch (const cn::Error&) { return !inbox_has(envelope); }
                return false;
            };
            auto remote_quote = [&](const cn::Id& request_id, std::uint64_t sequence) {
                return Record(crypto, *remote_key, cn::Kind::Quote, genesis, local_id, {
                    {"artifact_digest", cn::Hex(Id(1))}, {"asset", "BTX"}, {"fee_cap_atoms", "0"}, {"input_digest", cn::Hex(Id(2))},
                    {"max_active_ms", "1000"}, {"max_atoms", "1000"}, {"offer_id", cn::Hex(crypto->RecordId(remote_offer))},
                    {"policy_digest", cn::Hex(Id(3))}, {"price_atoms_per_hour", "3600000"}, {"profile_id", "btx-cpu-matmul-v1"},
                    {"ready_deadline_ms", std::to_string(cn::EpochMs() + 30'000)}, {"request_id", cn::Hex(request_id)},
                    {"requester_identity", cn::Hex(local_id)}, {"runtime_profile", "btx-cpu-matmul-v1"}, {"slots", "1"}}, cn::EpochMs(), sequence);
            };
            const auto lease_id = Id(0x61), attempt_id = Id(0x62);
            auto remote_ack = [&](const cn::Id& lease, std::uint64_t sequence) {
                return Record(crypto, *remote_key, cn::Kind::LeaseAck, genesis, local_id, {{"attempt_id", cn::Hex(attempt_id)},
                    {"lease_id", cn::Hex(lease)}, {"max_active_ms", "1000"}, {"profile_id", "btx-cpu-matmul-v1"}, {"quote_id", cn::Hex(Id(4))}}, cn::EpochMs(), sequence);
            };
            Check(refused(remote_quote({}, 100)), "unsolicited remote quote is not stored");
            Check(refused(remote_ack(lease_id, 100)), "lease record without a local reservation is not stored");
            const auto request = Record(crypto, *local_key, cn::Kind::QuoteRequest, genesis, remote_id, {{"artifact_digest", cn::Hex(Id(1))},
                {"input_digest", cn::Hex(Id(2))}, {"max_active_ms", "1000"}, {"max_atoms", "1000"},
                {"offer_id", cn::Hex(crypto->RecordId(remote_offer))}, {"slots", "1"}}, cn::EpochMs(), 100);
            send(request);
            const auto answer = remote_quote(crypto->RecordId(request), 101);
            service->ImportPrivate(answer);
            Check(inbox_has(answer), "a quote answering the local request is stored");
            Check(service->ActiveLeaseCount(remote_id) == 0, "no active leases before local reservation");
            const auto reservation = Record(crypto, *local_key, cn::Kind::Reservation, genesis, remote_id, {{"attempt_id", cn::Hex(attempt_id)},
                {"idempotency_key", cn::Hex(lease_id)}, {"lease_id", cn::Hex(lease_id)}, {"mandate_id", cn::Hex(Id(5))},
                {"quote_id", cn::Hex(crypto->RecordId(answer))}}, cn::EpochMs(), 101);
            send(reservation);
            const auto ack = remote_ack(lease_id, 101);
            service->ImportPrivate(ack);
            Check(inbox_has(ack), "a lease record for the local reservation is stored");
            Check(service->ActiveLeaseCount(remote_id) == 1, "active lease count increments on local reservation");
            const auto lease_id2 = Id(0x64);
            const auto reservation2 = Record(crypto, *local_key, cn::Kind::Reservation, genesis, remote_id, {{"attempt_id", cn::Hex(attempt_id)},
                {"idempotency_key", cn::Hex(lease_id2)}, {"lease_id", cn::Hex(lease_id2)}, {"mandate_id", cn::Hex(Id(6))},
                {"quote_id", cn::Hex(crypto->RecordId(answer))}}, cn::EpochMs(), 102);
            send(reservation2);
            Check(service->ActiveLeaseCount(remote_id) == 2, "second concurrent local reservation lifts active lease count to 2");
            const auto stop1 = Record(crypto, *remote_key, cn::Kind::Stop, genesis, local_id, {
                {"attempt_id", cn::Hex(attempt_id)}, {"final_active_ms", "0"}, {"job_id", cn::Hex(Id(0x65))},
                {"last_receipt_id", cn::Hex(cn::Id{})}, {"lease_id", cn::Hex(lease_id)},
                {"process_terminated", "true"}, {"reason", "DONE"}, {"sandbox_disposed", "true"}}, cn::EpochMs(), 103);
            service->ImportPrivate(stop1);
            Check(service->ActiveLeaseCount(remote_id) == 1, "incoming Stop decrements active lease count");
            Check(refused(remote_ack(Id(0x63), 102)), "a lease record for another lease is not stored");
        }
        {
            // Enforce ComputeNet allowlist before persisting cnoffer into shared_p2p catalog.
            const auto unlisted_key = std::make_shared<cc::Key>(crypto->GenerateIdentity());
            const auto unlisted_id = crypto->Identity(provider->export_public_der(*unlisted_key));
            const auto unlisted_offer = Record(crypto, *unlisted_key, cn::Kind::Offer, genesis, {}, remote_offer.fields, cn::EpochMs(), 1);
            btx::commercial::Book::Instance().SetAllowlist(p2p::Service::ComputeNet, {remote_id});
            const auto rejected_unlisted_before = transport.Status()["rejected"].getInt<std::uint64_t>();
            Check(transport.Receive(2, "cnoffer", cn::EncodeEnvelope(unlisted_offer)), "unlisted cnoffer queued");
            WaitFor([&] { return transport.Status()["rejected"].getInt<std::uint64_t>() > rejected_unlisted_before; },
                    "unlisted cnoffer was not rejected by ComputeNet allowlist");
            const auto persisted = core.Page(p2p::Service::ComputeNet, "", 64, cn::EpochMs() / 1000);
            const bool leaked = std::any_of(persisted.begin(), persisted.end(),
                [&](const p2p::Record& rec) { return rec.key == cn::Hex(unlisted_id); });
            btx::commercial::Book::Instance().SetAllowlist(p2p::Service::ComputeNet, {});
            Check(!leaked, "un-allowlisted cnoffer must not persist in shared_p2p catalog");
        }
        {
            // The public catalog keeps at most 2047 identities. Expired entries
            // must not hold that space once the catalog is full.
            std::vector<cc::Key> keys;
            for (int i = 0; i < 2049; ++i) keys.push_back(crypto->GenerateIdentity());
            const auto sign_start = std::chrono::steady_clock::now();
            for (int i = 0; i < 16; ++i) (void)Record(crypto, keys[i], cn::Kind::Offer, genesis, {}, remote_offer.fields, cn::EpochMs(), 1);
            const auto per_offer_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - sign_start).count() / 16 + 1;
            const auto ttl_ms = static_cast<std::uint64_t>(per_offer_ms) * 2 * 2049 + 3000;
            auto short_offer = [&](const cc::Key& key) {
                cn::Envelope offer; offer.kind = cn::Kind::Offer; offer.genesis = genesis; offer.sequence = 1;
                offer.created_ms = cn::EpochMs(); offer.expires_ms = offer.created_ms + ttl_ms; offer.fields = remote_offer.fields;
                crypto->Sign(offer, key); return offer;
            };
            auto refused_as_full = [&](const cn::Envelope& offer) {
                try { service->ImportPublic(offer); } catch (const cn::Error& error) { return error.code() == cn::ErrorCode::ResourceExhausted; }
                return false;
            };
            std::size_t used = 0; bool full = false;
            std::uint64_t last_expiry = 0;
            while (used + 1 < keys.size()) {
                const auto offer = short_offer(keys[used++]); last_expiry = offer.expires_ms;
                if (refused_as_full(offer)) { full = true; break; }
            }
            Check(full, "public catalog reaches its identity bound");
            Check(refused_as_full(short_offer(keys[used++])), "a full catalog of live offers still refuses a new identity");
            while (cn::EpochMs() <= last_expiry) std::this_thread::sleep_for(std::chrono::milliseconds(50));
            const auto fresh = Record(crypto, keys[used], cn::Kind::Offer, genesis, {}, remote_offer.fields, cn::EpochMs(), 1);
            Check(!service->ImportPublic(fresh).duplicate, "an expired entry gives way to a new identity once the catalog is full");
            const auto listed = service->Offers(64).records;
            Check(std::any_of(listed.begin(), listed.end(), [&](const cn::Envelope& offer) { return offer.sender == fresh.sender; }),
                  "the new identity's offer is listed");
        }
        transport.PeerClosed(1); transport.PeerClosed(2);
        Check(transport.Status()["observed_peers"].getInt<std::uint64_t>() == 0, "closed peers removed");
        transport.Stop(); service->Stop(); Check(!core.ComputeNetAvailable() && core.Running(), "transport shutdown preserves shared core");
        std::cout << "PASS native public/private transport checks=" << checks << " delivery=in-process CryptoCore=PublicTest physical_hosts=1 deployment_qualified=false\n";
        return 0;
    } catch (const std::exception& exception) { std::cerr << "FAIL transport: " << exception.what() << '\n'; return 1; }
}
