// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/identity.h>
#if defined(COMPUTENET_HAVE_PRIVATE_MESSAGE) && COMPUTENET_HAVE_PRIVATE_MESSAGE && !defined(_WIN32)
#include "../cryptocore/src/tls_qualification.hpp"
#include <mutex>
namespace computenet {
namespace {
constexpr const char* RECORD_CONTEXT = "BTX/ComputeNet/Record/v1";
struct Authority {
    UniValue manifest;
    std::shared_ptr<btx::cryptocore::Provider> provider;
    std::shared_ptr<CryptoContext> crypto;
    std::string key_ref;
    Id identity{};
    std::mutex mutex;
    btx::cryptocore::Key Key() {
        btx::cryptocore::RequireQualifiedService(*provider, manifest, "computenet_sign");
        Vault vault{*provider, manifest};
        const auto document = vault.load(key_ref);
        require(str(document["metadata"], "purpose") == "IDENTITY", "ComputeNet requires a dedicated identity-purpose key");
        return vault.get(key_ref, "ML-DSA-87", btx::cryptocore::bytes_of(RECORD_CONTEXT));
    }
};
}
LocalIdentity LoadLocalIdentity(const std::string& path, const Id& genesis, bool regtest) {
    auto raw = readfile(path, 1024 * 1024);
    auto state = std::make_shared<Authority>();
    state->manifest = parse({raw.begin(), raw.end()});
    auto options = ::config(state->manifest);
    require(options.mode == btx::cryptocore::Mode::Approved || regtest,
            "ComputeNet PUBLIC_TEST identity is regtest-only");
    if (options.mode == btx::cryptocore::Mode::Approved) {
        raw = readfile(path, 1024 * 1024, false, true);
        state->manifest = parse({raw.begin(), raw.end()});
        options = ::config(state->manifest);
    }
    state->provider = std::make_shared<btx::cryptocore::Provider>(options);
    btx::cryptocore::RequireQualifiedService(*state->provider, state->manifest, "computenet_verify");
    const auto settings = state->manifest["computenet"];
    if(settings.exists("transport")) shape(settings, {"key_ref", "identity", "owner_identity", "transport"});
    else shape(settings, {"key_ref", "identity", "owner_identity"});
    state->key_ref = str(settings, "key_ref");
    state->crypto = std::make_shared<CryptoContext>(state->provider, regtest);
    auto key = state->Key();
    state->identity = state->crypto->Identity(state->provider->export_public_der(key));
    require(Hex(state->identity) == str(settings, "identity"), "ComputeNet key does not match provisioned identity");
    LocalIdentity result;
    result.crypto = state->crypto;
    result.identity = state->identity;
    result.options = settings;
    if (settings.exists("transport")) {
        btx::cryptocore::RequireQualifiedService(*state->provider, state->manifest, "computenet_private_message");
        const auto transport = settings["transport"];
        shape(transport, {"kem_key_ref", "enrollments"});
        Vault vault{*state->provider, state->manifest};
        auto signer = std::make_shared<btx::cryptocore::Key>(vault.get(state->key_ref, "ML-DSA-87",
            btx::cryptocore::bytes_of("BTX/CryptoCore/PrivateMessage/v1")));
        const auto kem_ref = str(transport, "kem_key_ref");
        const auto metadata = vault.load(kem_ref)["metadata"];
        require(str(metadata, "purpose") == "TRANSPORT", "ComputeNet private-message key requires TRANSPORT purpose");
        auto kem = std::make_shared<btx::cryptocore::Key>(vault.get(kem_ref, "ML-KEM-1024",
            btx::cryptocore::bytes_of("BTX/ComputeNet/Private/v1")));
        const auto pinned_signer = state->provider->export_public_der(*signer);
        const auto pinned_kem = state->provider->export_public_der(*kem);
        auto guard = [state, kem_ref, pinned_signer, pinned_kem] {
            std::lock_guard lock(state->mutex);
            btx::cryptocore::RequireQualifiedService(*state->provider, state->manifest, "computenet_private_message");
            // Reopen the protected vault on every operation. A cached private
            // endpoint may not continue using a retired or replaced key.
            Vault current{*state->provider, state->manifest};
            require(str(current.load(state->key_ref)["metadata"], "purpose") == "IDENTITY" &&
                    str(current.load(kem_ref)["metadata"], "purpose") == "TRANSPORT", "private endpoint key purpose changed");
            auto current_signer = current.get(state->key_ref, "ML-DSA-87", btx::cryptocore::bytes_of("BTX/CryptoCore/PrivateMessage/v1"));
            auto current_kem = current.get(kem_ref, "ML-KEM-1024", btx::cryptocore::bytes_of("BTX/ComputeNet/Private/v1"));
            require(state->provider->export_public_der(current_signer) == pinned_signer && state->provider->export_public_der(current_kem) == pinned_kem,
                    "private endpoint key changed without reenrollment");
        };
        result.private_transport = std::make_shared<PrivateTransport>(state->crypto, genesis, signer, kem, 128, std::move(guard));
        require(transport["enrollments"].isArray() && transport["enrollments"].size() <= 128, "bounded private peer enrollment list required");
        for (const auto& peer : transport["enrollments"].getValues()) {
            shape(peer, {"identity", "signing_public_der_hex", "kem_public_der_hex", "not_before_ms", "expires_ms", "revision"});
            result.private_transport->Enroll({ParseId(str(peer, "identity")), ParseHex(str(peer, "signing_public_der_hex"), 4096),
                ParseHex(str(peer, "kem_public_der_hex"), 4096), num(peer, "not_before_ms"), num(peer, "expires_ms"), num(peer, "revision")});
        }
    }
    result.sign = [state](Envelope& envelope) {
        std::lock_guard lock(state->mutex);
        auto key = state->Key();
        require(state->crypto->Identity(state->provider->export_public_der(key)) == state->identity,
                "ComputeNet vault identity changed without enrollment");
        state->crypto->Sign(envelope, key);
    };
    return result;
}
} // namespace computenet
#else
namespace computenet {
LocalIdentity LoadLocalIdentity(const std::string&, const Id&, bool) {
    throw Error(ErrorCode::CryptoCoreUnavailable, "native CryptoCore vault integration requires qualified platform services in this build");
}
}
#endif
