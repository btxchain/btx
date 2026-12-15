// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#pragma once
#include <btx/cryptocore/provider.hpp>
#include <chrono>
#include <memory>

namespace btx::cryptocore {
// This record is signed by the deployment qualification authority, independently
// enrolled in the application. It is not supplied by an RPC caller or the HSM vendor.
struct HsmQualification {
    std::string id;
    std::string certificate_id;
    std::string approved_service_reference;
    std::string module_file;
    std::string module_sha256;
    std::string provider_name;
    std::string provider_version;
    // The optional PKCS#11 vendor driver is independently pinned, not selected by environment.
    std::string token_module_file;
    std::string token_module_sha256;
    std::string operating_environment;
    std::string key_uri;
    std::string public_key_sha384;
    Algorithm algorithm{Algorithm::MlDsa44};
    std::vector<std::string> signature_contexts;
    std::string approved_indicator_parameter{"fips-indicator"};
    std::uint64_t not_before_utc{};
    std::uint64_t expires_utc{};
    std::uint64_t revocation_epoch{};
    std::uint64_t max_message_bytes{16*1024*1024};
};
struct SignedHsmQualification { HsmQualification record; Bytes signature; };
// Versioned canonical binary encoding: fixed field order, length-delimited printable ASCII,
// uint64 big endian, contexts in ascending unique byte order. No JSON ambiguity.
Bytes encode_hsm_qualification(const HsmQualification& record);
void validate_pkcs11_private_uri(const std::string& uri);
// Enrollment helper. PIN plaintext remains in cleansing memory only; returned
// AES256GCM envelope is safe to persist as a 0600 file. Never put PINs in argv/env.
Bytes seal_hsm_pin(const Provider& software, ByteView key32, const HsmQualification& record, ByteView pin);
struct HsmEvidence {
    std::string qualification_sha384;
    std::string qualification_id;
    std::string certificate_id;
    std::string provider_name;
    std::string provider_version;
    std::string public_key_sha384;
    std::uint64_t revocation_epoch{};
};
class HsmProvider final {
public:
    // approved_software and independently enrolled qualification_authority must
    // outlive this signer. Root qualification key can be ML-DSA44/87 or SLHDSA.
    HsmProvider(const Provider& approved_software, const Key& qualification_authority,
                const SignedHsmQualification& qualification,
                ByteView encrypted_pin_envelope, ByteView pin_decryption_key32,
                std::uint64_t minimum_revocation_epoch);
    ~HsmProvider();
    HsmProvider(const HsmProvider&)=delete;
    HsmProvider& operator=(const HsmProvider&)=delete;
    const HsmEvidence& evidence() const noexcept;
    Bytes public_key_der() const;
    // Every result must have a provider indicator of exactly 1 and pass the
    // independent software verifier before it is returned to the caller.
    Bytes sign(ByteView message,ByteView context);
    void revoke() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
