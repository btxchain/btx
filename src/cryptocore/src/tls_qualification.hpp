// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include "bridge_internal.hpp"
#include <ctime>

namespace btx::cryptocore {
inline void RequireQualifiedService(const Provider& provider, const UniValue& manifest,
                                    const std::string& required_service)
{
    if (provider.mode() != Mode::Approved) return;
    const auto services = ::evidence(provider, manifest);
    require(services["deployment_qualified"].isBool() && services["deployment_qualified"].get_bool(),
            "cryptographic service deployment unqualified");
    require(services["qualified_services"].isArray(), "individual service qualification missing");
    bool present = false;
    for (const auto& service : services["qualified_services"].getValues())
        if (str(service,"operation") == required_service) present = true;
    require(present, "requested cryptographic service is outside the qualified scope");
}
// Shared by every approved TLS application binding. A provider identifier alone
// does not qualify pure-PQ TLS, the local certificate or its key provenance.
inline void ValidateTlsQualification(const Provider& provider, const UniValue& manifest,
                                     const UniValue& config, const std::string& certificate_pem,
                                     const std::string& trust_roots_pem,
                                     const std::string& required_service = "gateway_tls")
{
    if (provider.mode() != Mode::Approved) return;
    RequireQualifiedService(provider, manifest, required_service);
    const auto raw = readfile(str(config, "tls_qualification_file"), 65536, false, true);
    require(hex(provider.hash(Digest::Sha384, raw)) == str(config, "tls_qualification_sha384"),
            "TLS qualification integrity");
    const auto claim = parse({raw.begin(), raw.end()});
    shape(claim, {"version", "qualification_id", "profile_id", "provider_qualification_id",
                  "module_sha256", "config_sha256", "library_version", "operating_environment",
                  "certificate_sha384", "trust_roots_sha384", "key_provenance_ref",
                  "approved_service_reference", "not_before_utc", "expires_utc", "status", "scope"});
    const auto& observed = provider.evidence();
    const auto now = std::time(nullptr);
    const auto start = num(claim, "not_before_utc"), end = num(claim, "expires_utc");
    require(num(claim, "version") == 1 && str(claim, "qualification_id") == str(config, "tls_qualification_id") &&
                str(claim, "profile_id") == str(config, "profile") &&
                str(claim, "provider_qualification_id") == observed.deployment_qualification_id &&
                str(claim, "module_sha256") == observed.module_sha256 &&
                str(claim, "config_sha256") == observed.config_sha256 &&
                str(claim, "library_version") == observed.library_version &&
                str(claim, "operating_environment") == observed.operating_environment &&
                str(claim, "certificate_sha384") == hex(provider.hash(Digest::Sha384, bytes_of(certificate_pem))) &&
                str(claim, "trust_roots_sha384") == hex(provider.hash(Digest::Sha384, bytes_of(trust_roots_pem))) &&
                !str(claim, "key_provenance_ref").empty() && !str(claim, "approved_service_reference").empty() &&
                str(claim, "scope") == "pure-pq-mutual-tls" && str(claim, "status") == "QUALIFIED" &&
                now >= 0 && start <= static_cast<std::uint64_t>(now) && end > static_cast<std::uint64_t>(now) &&
                end - start <= 366ull * 86400,
            "TLS construction unqualified, mismatched, revoked, or expired");
}
} // namespace btx::cryptocore
