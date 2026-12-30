// Copyright (c) 2026 The BTX developers. MIT software license.
// Native cryptography and durable ledger tests using explicit PublicTest keys.
// This does not establish Approved/FIPS deployment or hardware confidentiality.
#include <computenet/private_transport.h>
#include <btx/cryptocore/private_message.hpp>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#ifndef _WIN32
#include <unistd.h>
#endif

namespace cn = computenet;
namespace cc = btx::cryptocore;
namespace {
int checks{0};
void Check(bool condition, const char* name)
{
    if (!condition) throw std::runtime_error(name);
    ++checks;
}
template <class Function> void Refused(Function&& function, const char* name)
{
    bool rejected{false};
    try { function(); } catch (const std::exception&) { rejected = true; }
    Check(rejected, name);
}
cn::Id Id(unsigned char value) { cn::Id result{}; result.fill(value); return result; }
cn::Envelope Record(const std::shared_ptr<cn::CryptoContext>& crypto, const cc::Key& signer,
                    cn::Kind kind, cn::Id genesis, cn::Id recipient, cn::Fields fields,
                    std::uint64_t now_ms, std::uint64_t sequence)
{
    cn::Envelope result;
    result.kind = kind;
    result.genesis = genesis;
    result.recipient = recipient;
    result.fields = std::move(fields);
    result.sequence = sequence;
    result.created_ms = now_ms;
    result.expires_ms = now_ms + 60'000;
    crypto->Sign(result, signer);
    return result;
}
cn::PeerEnrollment Enrollment(const std::shared_ptr<cn::CryptoContext>& crypto,
                              const cc::Key& signer, const cc::Key& kem,
                              std::uint64_t now_ms, std::uint64_t revision = 1)
{
    auto der = crypto->Provider()->export_public_der(signer);
    return {crypto->Identity(der), der, crypto->Provider()->export_public_der(kem),
            now_ms - 1000, now_ms + 120'000, revision};
}
cn::Bytes Wrap(const cn::Id& sender, const cn::Id& recipient, const cn::Bytes& wire)
{
    cn::Bytes result{'B','T','X','C','N','P','M','1'};
    result.insert(result.end(), sender.begin(), sender.end());
    result.insert(result.end(), recipient.begin(), recipient.end());
    for (int shift = 24; shift >= 0; shift -= 8) result.push_back(wire.size() >> shift);
    result.insert(result.end(), wire.begin(), wire.end());
    return result;
}
struct Directory {
    std::string path;
    Directory()
    {
#ifndef _WIN32
        // The journals refuse a symlink in their path, and /tmp is one on macOS.
        auto pattern = (std::filesystem::canonical(std::filesystem::temp_directory_path()) / "btx-cn-private-XXXXXX").string();
        auto made = ::mkdtemp(pattern.data());
        if (!made) throw std::runtime_error("private test directory unavailable");
        path = made;
#endif
    }
    ~Directory() { if (!path.empty()) std::filesystem::remove_all(path); }
};
}

int main()
{
    if (!cn::PrivateTransport::Supported()) {
        std::cerr << "NOT_RUN private transport: CryptoCore platform services unavailable\n";
        return 77;
    }
    try {
        const auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        auto provider = std::make_shared<cc::Provider>(cc::Config::public_test());
        auto crypto = std::make_shared<cn::CryptoContext>(provider, true);
        auto owner_key = std::make_shared<cc::Key>(crypto->GenerateIdentity());
        auto provider_key = std::make_shared<cc::Key>(crypto->GenerateIdentity());
        auto requester_key = std::make_shared<cc::Key>(crypto->GenerateIdentity());
        auto owner_kem = std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlKem1024));
        auto provider_kem = std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlKem1024));
        auto requester_kem = std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlKem1024));
        const auto owner_id = crypto->Identity(provider->export_public_der(*owner_key));
        const auto provider_id = crypto->Identity(provider->export_public_der(*provider_key));
        const auto requester_id = crypto->Identity(provider->export_public_der(*requester_key));
        const auto genesis = Id(0x42);
        cn::PrivateTransport owner(crypto, genesis, owner_key, owner_kem);
        cn::PrivateTransport supplier(crypto, genesis, provider_key, provider_kem);
        const auto owner_enrollment = Enrollment(crypto, *owner_key, *owner_kem, now_ms);
        const auto provider_enrollment = Enrollment(crypto, *provider_key, *provider_kem, now_ms);
        owner.Enroll(provider_enrollment);
        supplier.Enroll(owner_enrollment);
        Check(supplier.Enrolled(owner_id, now_ms) && !supplier.Enrolled(requester_id, now_ms), "enrollment lookup separates trusted and unknown peers");
        Check(!supplier.Enrolled(owner_id, owner_enrollment.not_before_ms - 1) &&
              !supplier.Enrolled(owner_id, owner_enrollment.expires_ms), "enrollment lookup respects both validity bounds");
        Check(owner.LocalIdentity() == owner_id && supplier.LocalIdentity() == provider_id, "local identity binding");
        Refused([&] { owner.Enroll(provider_enrollment); }, "enrollment revision rollback refused");
        auto wrong_enrollment = provider_enrollment;
        wrong_enrollment.identity = requester_id;
        Refused([&] { owner.Enroll(wrong_enrollment); }, "unrelated signing identity refused");
        wrong_enrollment = provider_enrollment;
        wrong_enrollment.revision = 2;
        wrong_enrollment.expires_ms = wrong_enrollment.not_before_ms;
        Refused([&] { owner.Enroll(wrong_enrollment); }, "invalid enrollment validity refused");
        auto weak_kem = std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlKem768));
        Refused([&] { cn::PrivateTransport weak(crypto, genesis, owner_key, weak_kem); }, "ML-KEM-768 local downgrade refused");
        auto weak_signer = std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlDsa44));
        Refused([&] { cn::PrivateTransport weak(crypto, genesis, weak_signer, owner_kem); }, "ML-DSA-44 local downgrade refused");
        cn::PrivateTransport one_peer(crypto, genesis, owner_key, owner_kem, 1);
        one_peer.Enroll(provider_enrollment);
        Refused([&] { one_peer.Enroll(Enrollment(crypto, *requester_key, *requester_kem, now_ms)); }, "enrollment table bounded");

        Directory directory;
        cn::LedgerConfig config;
        config.genesis = genesis;
        config.provider_identity = provider_id;
        config.owner_identity = owner_id;
        config.journal_path = directory.path + "/journal";
        auto ledger = std::make_unique<cn::Ledger>(crypto, config);
        cn::Policy policy;
        policy.hosting_enabled = true;
        policy.capacity_slots = 2;
        policy.price_atoms_per_hour = 3'600'000;
        ledger->SetPolicy(policy);
        policy = ledger->GetPolicy();
        const auto offer = Record(crypto, *provider_key, cn::Kind::Offer, genesis, {}, {
            {"asset", "BTX"}, {"capacity_slots", "2"}, {"egress_policy", "DENY"},
            {"isolation_profile", "test-fixture"}, {"max_active_ms", "1000"},
            {"policy_digest", cn::Hex(policy.digest)}, {"price_atoms_per_hour", "3600000"},
            {"profile_id", policy.profile}, {"region", policy.region}, {"runtime_profile", policy.runtime}}, now_ms, 1);
        ledger->Apply(offer, now_ms);
        const auto quote = Record(crypto, *provider_key, cn::Kind::Quote, genesis, requester_id, {
            {"artifact_digest", cn::Hex(Id(1))}, {"asset", "BTX"}, {"fee_cap_atoms", "0"},
            {"input_digest", cn::Hex(Id(2))}, {"max_active_ms", "1000"}, {"max_atoms", "1000"},
            {"offer_id", cn::Hex(crypto->RecordId(offer))}, {"policy_digest", cn::Hex(policy.digest)},
            {"price_atoms_per_hour", "3600000"}, {"profile_id", policy.profile},
            {"ready_deadline_ms", std::to_string(now_ms + 30'000)}, {"request_id", cn::Hex(cn::Id{})}, {"requester_identity", cn::Hex(requester_id)},
            {"runtime_profile", policy.runtime}, {"slots", "1"}}, now_ms, 2);
        ledger->Apply(quote, now_ms);
        auto mandate = Record(crypto, *owner_key, cn::Kind::Mandate, genesis, provider_id, {
            {"asset", "BTX"}, {"max_active_ms", "1000"}, {"max_atoms", "1000"},
            {"provider_identity", cn::Hex(provider_id)}, {"quote_id", cn::Hex(crypto->RecordId(quote))},
            {"requester_identity", cn::Hex(requester_id)}, {"revocation_epoch", "0"}, {"slots", "1"}}, now_ms, 1);
        const auto wire = owner.Seal(mandate, now_ms);
        int guard_calls{0};
        auto refused_guard = [&] { ++guard_calls; throw std::runtime_error("current authority was retired"); };
        cn::PrivateTransport guarded_owner(crypto, genesis, owner_key, owner_kem, 128, refused_guard);
        cn::PrivateTransport guarded_supplier(crypto, genesis, provider_key, provider_kem, 128, refused_guard);
        guarded_owner.Enroll(provider_enrollment);
        guarded_supplier.Enroll(owner_enrollment);
        Refused([&] { guarded_owner.Seal(mandate, now_ms); }, "current retired authority refuses sealing with cached keys");
        bool guarded_apply{false};
        Refused([&] { guarded_supplier.Receive(wire, now_ms, [&](const cn::Envelope&, std::uint64_t) {
            guarded_apply = true; return cn::ApplyResult{};
        }); }, "current retired authority refuses opening with cached keys");
        Check(guard_calls == 2 && !guarded_apply, "both private boundaries recheck authority before application");
        const auto plaintext = cn::EncodeEnvelope(mandate);
        Check(std::search(wire.begin(), wire.end(), plaintext.begin(), plaintext.end()) == wire.end(), "signed record is encrypted in transport");
        Refused([&] { supplier.Receive(wire, now_ms, {}); }, "durable callback required");
        Refused([&] { supplier.Receive(wire, now_ms, [](const cn::Envelope&, std::uint64_t) -> cn::ApplyResult {
            throw std::runtime_error("injected before durable acceptance");
        }); }, "failed durable admission propagates without acknowledgment");
        Check(!ledger->GetRecord(crypto->RecordId(mandate)).has_value(), "failed admission did not persist or consume record");
        auto apply = [&](const cn::Envelope& record, std::uint64_t now) { return ledger->Apply(record, now); };
        auto accepted = supplier.Receive(wire, now_ms, apply);
        Check(!accepted.duplicate && accepted.record_id == crypto->RecordId(mandate), "sealed mandate durably accepted");
        Check(ledger->GetRecord(accepted.record_id).has_value(), "durable inbox record exists before return");
        const auto records_after = ledger->Health().records;
        Check(supplier.Receive(wire, now_ms, apply).duplicate, "identical encrypted retry idempotent");
        Check(supplier.Receive(owner.Seal(mandate, now_ms), now_ms, apply).duplicate, "new ciphertext of same signed record idempotent");
        Check(ledger->Health().records == records_after, "retries created no duplicate durable records");

        int attempts{0};
        auto should_not_apply = [&](const cn::Envelope& record, std::uint64_t now) {
            ++attempts;
            return ledger->Apply(record, now);
        };
        auto tampered = wire;
        tampered.back() ^= 1;
        Refused([&] { supplier.Receive(tampered, now_ms, should_not_apply); }, "outer authenticated signature tamper refused");
        tampered = wire;
        tampered[40] ^= 1;
        Refused([&] { supplier.Receive(tampered, now_ms, should_not_apply); }, "recipient substitution refused before decryption");
        tampered = wire;
        tampered[8] ^= 1;
        Refused([&] { supplier.Receive(tampered, now_ms, should_not_apply); }, "unenrolled sender substitution refused");
        tampered = wire;
        tampered.push_back(0);
        Refused([&] { supplier.Receive(tampered, now_ms, should_not_apply); }, "trailing frame bytes refused");
        for (std::size_t length : {0, 7, 8, 39, 40, 71, 72, 75, 76}) {
            Refused([&] { supplier.Receive(std::span<const std::uint8_t>(wire).first(length), now_ms, should_not_apply); }, "truncated frame refused");
        }
        Refused([&] { supplier.Receive(cn::Bytes(cn::MAX_PRIVATE_FRAME_BYTES + 1), now_ms, should_not_apply); }, "oversized frame refused");
        Refused([&] { supplier.Receive(wire, mandate.expires_ms, should_not_apply); }, "expired transport refused");
        cn::PrivateTransport wrong_network(crypto, Id(0x43), provider_key, provider_kem);
        wrong_network.Enroll(owner_enrollment);
        Refused([&] { wrong_network.Receive(wire, now_ms, should_not_apply); }, "cross-network private replay refused");
        Check(attempts == 0, "malformed network inputs never reached durable callback");

        cc::MessageBinding binding{cn::Hex(genesis), cn::PRIVATE_APPLICATION, cn::Hex(owner_id),
            cn::Hex(provider_id), cn::Hex(crypto->RecordId(mandate)), mandate.sequence, mandate.expires_ms / 1000};
        auto forge = [&](const cc::MessageBinding& altered, const cn::Envelope& inner) {
            return Wrap(owner_id, provider_id, cc::seal_message(*provider, *owner_key, *provider_kem, altered, cn::EncodeEnvelope(inner)));
        };
        auto changed = binding;
        changed.operation_id = cn::Hex(Id(0x55));
        Refused([&] { supplier.Receive(forge(changed, mandate), now_ms, should_not_apply); }, "authenticated operation ID substitution refused");
        changed = binding;
        ++changed.sequence;
        Refused([&] { supplier.Receive(forge(changed, mandate), now_ms, should_not_apply); }, "authenticated sequence substitution refused");
        changed = binding;
        ++changed.expires_at;
        Refused([&] { supplier.Receive(forge(changed, mandate), now_ms, should_not_apply); }, "authenticated expiry substitution refused");
        changed = binding;
        changed.application = "BTX/ModelNet/Private/v1";
        Refused([&] { supplier.Receive(forge(changed, mandate), now_ms, should_not_apply); }, "cross-application substitution refused");
        auto other_signer = mandate;
        crypto->Sign(other_signer, *requester_key);
        changed = binding;
        changed.operation_id = cn::Hex(crypto->RecordId(other_signer));
        Refused([&] { supplier.Receive(forge(changed, other_signer), now_ms, should_not_apply); }, "signed inner record cannot select an unenrolled sender");
        Check(attempts == 0, "authenticated invalid bindings never reached ledger");

        ledger.reset();
        ledger = std::make_unique<cn::Ledger>(crypto, config);
        cn::PrivateTransport restarted(crypto, genesis, provider_key, provider_kem);
        restarted.Enroll(owner_enrollment);
        Check(restarted.Receive(wire, now_ms, apply).duplicate, "restart retained durable replay state");
        Check(ledger->Health().records == records_after, "restart replay did not repeat an economic effect");
        restarted.Revoke(owner_id, 2);
        Check(!restarted.Enrolled(owner_id, now_ms), "revoked enrollment cannot trigger a new handshake");
        Refused([&] { restarted.Receive(wire, now_ms, apply); }, "live enrollment revocation blocks existing ciphertext");
        Refused([&] { restarted.Enroll(owner_enrollment); }, "old enrollment cannot revive revoked peer");
        Refused([&] { restarted.Revoke(owner_id, 2); }, "revocation rollback refused");
        auto renewed = owner_enrollment;
        renewed.revision = 3;
        restarted.Enroll(renewed);
        Check(restarted.Enrolled(owner_id, now_ms), "later explicit reenrollment is observable");
        Check(restarted.Receive(wire, now_ms, apply).duplicate, "explicit later local reenrollment retains old replay state");
        Check(!ledger->Health().settlement_qualified && ledger->Health().automatic_spend_atoms == 0,
              "private record acceptance creates no wallet power or payment");
        std::cout << "PASS private transport checks=" << checks
                  << " CryptoCore=PublicTest ML-DSA87+ML-KEM1024 durable_ledger=true deployment_qualified=false\n";
        return 0;
    } catch (const std::exception& exception) {
        std::cerr << "FAIL private transport: " << exception.what() << '\n';
        return 1;
    }
}
