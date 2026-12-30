// Copyright (c) 2026 The BTX developers. MIT license.
#include <modelnet/pq1_approved.h>
#ifdef BTX_WITH_CRYPTOCORE
#include <cryptocore/src/tls_qualification.hpp>
#include <btx/cryptocore/enrollment_state.hpp>
#include <btx/cryptocore/tls.hpp>
#include <modelnet/crypto.h>
#include <openssl/x509v3.h>
#include <mutex>
#include <optional>
#include <poll.h>

namespace modelnet {
namespace {
std::mutex selection_mutex;
std::shared_ptr<Pq1ApprovedRuntime> selected_runtime;
std::shared_ptr<btx::cryptocore::Provider> public_provider;
std::string selection_path, selection_error;

Enrollment ParseEnrollment(const UniValue& e)
{
    shape(e, {"organization", "node", "service", "endpoint", "application", "spki_sha384_b64",
              "credential_version", "revocation_epoch", "not_before", "not_after", "revoked"});
    require(e["revoked"].isBool(), "enrollment revocation boolean required");
    Enrollment out{str(e,"organization"), str(e,"node"), str(e,"service"), str(e,"endpoint"),
                   str(e,"application"), field(e,"spki_sha384_b64",48), num(e,"credential_version"),
                   num(e,"revocation_epoch"), static_cast<std::int64_t>(num(e,"not_before")),
                   static_cast<std::int64_t>(num(e,"not_after")), e["revoked"].get_bool()};
    require(out.service == "MODELNET" && out.application == "BTX-MODELNET" &&
            out.spki_sha384.size() == 48 && !out.organization.empty() && !out.node.empty() &&
            !out.endpoint.empty() && out.credential_version > 0 && out.revocation_epoch > 0 &&
            out.not_after > out.not_before, "ModelNet enrollment role/shape rejected");
    return out;
}
std::string ReadText(const std::string& path, bool secret = false, bool root_only = false)
{
    auto raw = readfile(path, 1024 * 1024, secret, root_only);
    return {raw.begin(), raw.end()};
}
struct SessionBinding {
    Enrollment peer;
    Bytes spki, exporter;
    bool valid{true};
};
int ContextIndex()
{
    static const int index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    require(index >= 0, "ModelNet context binding unavailable");
    return index;
}
int SessionIndex()
{
    static const int index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr,
        [](void*, void* data, CRYPTO_EX_DATA*, int, long, void*) { delete static_cast<SessionBinding*>(data); });
    require(index >= 0, "ModelNet session binding unavailable");
    return index;
}
bool SameAuthority(const Enrollment& a, const Enrollment& b)
{
    return a.organization == b.organization && a.node == b.node && a.service == b.service &&
           a.endpoint == b.endpoint && a.application == b.application &&
           a.credential_version == b.credential_version &&
           constant_time_equal(a.spki_sha384, b.spki_sha384);
}
// Both peers exchange the same exporter proof before application HTTP. The
// exporter includes the network/application/profile, so an enrolled key from a
// differently configured network cannot silently enter this application.
void ExchangeBinding(SSL* ssl, ByteView exporter)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    auto wait = [&](int result) {
        const int error = SSL_get_error(ssl, result);
        require(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE, "ModelNet exporter exchange failed");
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        require(left > 0, "ModelNet exporter exchange timeout");
        pollfd fd{SSL_get_fd(ssl), static_cast<short>(error == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN), 0};
        int result_poll;
        do { result_poll = poll(&fd, 1, static_cast<int>(left)); } while (result_poll < 0 && errno == EINTR);
        require(result_poll > 0 && !(fd.revents & (POLLERR | POLLNVAL)), "ModelNet exporter exchange unavailable");
    };
    Bytes wire{'B','T','X','M','B','1',0};
    wire.insert(wire.end(), exporter.begin(), exporter.end());
    size_t offset = 0;
    while (offset < wire.size()) {
        size_t n = 0;
        const int result = SSL_write_ex(ssl, wire.data()+offset, wire.size()-offset, &n);
        if (result == 1) { require(n > 0, "empty exporter write"); offset += n; }
        else wait(result);
    }
    Bytes observed(wire.size()); offset = 0;
    while (offset < observed.size()) {
        size_t n = 0;
        const int result = SSL_read_ex(ssl, observed.data()+offset, observed.size()-offset, &n);
        if (result == 1) { require(n > 0, "empty exporter read"); offset += n; }
        else wait(result);
    }
    require(constant_time_equal(observed, wire), "ModelNet network/application exporter mismatch");
}
} // namespace

struct Pq1ApprovedRuntime::Impl {
    UniValue manifest, config;
    std::shared_ptr<btx::cryptocore::Provider> provider;
    std::shared_ptr<TlsContext> context;
    TrustStore trust;
    std::unique_ptr<EnrollmentCheckpoint> checkpoint;
    std::vector<Enrollment> allowed, current;
    std::string certificate, roots, network;
    std::uint64_t epoch{0};
    Bytes snapshot_hash;
    std::mutex mutex;

    void Qualify()
    {
        provider->require_healthy();
        ValidateTlsQualification(*provider, manifest, config, certificate, roots, "modelnet_tls");
    }
    void Reload()
    {
        Qualify();
        const auto bytes = read_authority_file(str(config,"enrollment_snapshot"),
                                              num(config,"enrollment_authority_uid"), 1024 * 1024);
        const auto document = parse({bytes.begin(), bytes.end()});
        shape(document, {"version", "organization", "epoch", "expires_at", "entries"});
        require(num(document,"version") == 1 && document["entries"].isArray() &&
                num(document,"expires_at") > static_cast<std::uint64_t>(std::time(nullptr)),
                "ModelNet enrollment snapshot expired/invalid");
        const auto organization = str(document,"organization");
        const auto next = num(document,"epoch");
        const auto digest = provider->hash(Digest::Sha384, bytes_of(canonical(document)));
        checkpoint->accept(organization, next, digest);
        require(next >= epoch, "ModelNet enrollment rollback");
        if (next == epoch) {
            require(constant_time_equal(snapshot_hash, digest), "ModelNet snapshot equivocation");
            return;
        }
        std::vector<Enrollment> entries;
        for (const auto& row : document["entries"].getValues()) entries.push_back(ParseEnrollment(row));
        for (const auto& a : allowed)
            require(a.organization == organization && next >= a.revocation_epoch,
                    "ModelNet enrollment authority/floor mismatch");
        trust.replace(organization, next, entries);
        current = std::move(entries);
        epoch = next;
        snapshot_hash = digest;
    }
};

Pq1ApprovedRuntime::Pq1ApprovedRuntime(const std::string& path) : m_impl(std::make_unique<Impl>())
{
    auto& state = *m_impl;
    state.manifest = parse(ReadText(path));
    auto provider_config = ::config(state.manifest);
    if (provider_config.mode == Mode::Approved) (void)readfile(path, 1024 * 1024, false, true);
    provider_config.max_operation_bytes = RELEASE_WRAP_MAX_BYTES + 1024;
    state.provider = std::make_shared<btx::cryptocore::Provider>(provider_config);
    state.config = state.manifest["modelnet"];
    require(state.config.isObject(), "ModelNet cryptographic configuration required");
    const auto profile = str(state.config,"profile");
    Profile selected;
    if (profile == "BTX-PQ1-FIPS-V1") selected = Profile::Pq1Approved;
    else if (profile == "PUBLIC_TEST" && state.provider->mode() == Mode::PublicTest) selected = Profile::Pq1;
    else bad("ModelNet profile must preserve PQ1 parameter sets");
    state.network = str(state.config,"network");
    require(state.network.size() == 64 && state.network.find_first_not_of("0123456789abcdef") == std::string::npos,
            "ModelNet network genesis required");
    require(state.config["expected_peers"].isArray() && !state.config["expected_peers"].empty() &&
            state.config["expected_peers"].size() <= 4096, "ModelNet enrollment allowlist required");
    for (const auto& row : state.config["expected_peers"].getValues()) {
        auto peer = ParseEnrollment(row);
        require(!peer.revoked, "revoked ModelNet configured peer");
        for (const auto& old : state.allowed)
            require(!constant_time_equal(old.spki_sha384, peer.spki_sha384), "ambiguous ModelNet peer key");
        state.allowed.push_back(std::move(peer));
    }
    state.certificate = ReadText(str(state.config,"certificate_file"));
    state.roots = ReadText(str(state.config,"trust_roots_file"), false, state.provider->mode() == Mode::Approved);
    TlsConfig tls{selected, state.certificate, ReadText(str(state.config,"private_key_file"), true),
                  state.roots, str(state.config,"tls_qualification_id")};
    try {
        state.Qualify();
        state.context = std::make_shared<TlsContext>(state.provider, tls);
    } catch (...) {
        OPENSSL_cleanse(tls.private_key_pem.data(), tls.private_key_pem.size());
        throw;
    }
    OPENSSL_cleanse(tls.private_key_pem.data(), tls.private_key_pem.size());
    require(SSL_CTX_set_ex_data(state.context->native_handle(), ContextIndex(), this) == 1,
            "ModelNet runtime context binding failed");
    state.checkpoint = std::make_unique<EnrollmentCheckpoint>(str(state.config,"enrollment_state_file"),
        str(state.config,"enrollment_authority_checkpoint"), num(state.config,"enrollment_authority_uid"),
        state.provider->mode() == Mode::Approved);
    state.Reload();
}
Pq1ApprovedRuntime::~Pq1ApprovedRuntime() = default;
const std::shared_ptr<btx::cryptocore::Provider>& Pq1ApprovedRuntime::Provider() const { return m_impl->provider; }
bool Pq1ApprovedRuntime::Approved() const { return m_impl->provider->mode() == Mode::Approved; }
void Pq1ApprovedRuntime::Qualify() { std::lock_guard lock(m_impl->mutex); m_impl->Qualify(); }
void Pq1ApprovedRuntime::QualifyStorage()
{
    std::lock_guard lock(m_impl->mutex);
    m_impl->provider->require_healthy();
    RequireQualifiedService(*m_impl->provider, m_impl->manifest, "modelnet_storage");
}
void Pq1ApprovedRuntime::AuthorizeReleaseSecret(ByteView secret)
{
    require(secret.size() == 32, "ModelNet release secret length");
    if (!Approved()) return;
    std::lock_guard lock(m_impl->mutex);
    RequireQualifiedService(*m_impl->provider, m_impl->manifest, "modelnet_storage");
    const auto& records = m_impl->config["qualified_release_secrets"];
    require(records.isArray(), "approved storage requires release-secret provenance");
    const auto fingerprint = hex(m_impl->provider->hash(Digest::Sha384, secret));
    bool authorized = false;
    for (const auto& row : records.getValues()) {
        shape(row, {"sha384", "origin_ref", "generation_qualified", "expires_at"});
        if (str(row,"sha384") != fingerprint) continue;
        require(!authorized, "duplicate release-secret provenance");
        require(row["generation_qualified"].isBool() && row["generation_qualified"].get_bool() &&
                !str(row,"origin_ref").empty() && num(row,"expires_at") > static_cast<std::uint64_t>(std::time(nullptr)),
                "release-secret provenance is unqualified or expired");
        authorized = true;
    }
    require(authorized, "release secret is not enrolled for approved storage");
}
void* Pq1ApprovedRuntime::AcquireContext()
{
    Qualify();
    auto* context = m_impl->context->native_handle();
    require(SSL_CTX_up_ref(context) == 1, "ModelNet context retain failed");
    return context;
}
void Pq1ApprovedRuntime::Bind(void* opaque, const std::string& endpoint)
{
    auto* ssl = static_cast<SSL*>(opaque);
    require(ssl && SSL_get_ex_data(ssl, SessionIndex()) == nullptr, "ModelNet session already bound");
    require(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), ContextIndex()) == this,
            "ModelNet session belongs to another runtime");
    auto pending = std::make_unique<SessionBinding>();
    pending->valid = false;
    require(SSL_set_ex_data(ssl, SessionIndex(), pending.get()) == 1, "ModelNet binding state unavailable");
    auto* binding = pending.release(); // SSL owns it, including every failed attempt.
    auto& state = *m_impl;
    std::unique_lock lock(state.mutex);
    state.Reload();
    require(SSL_get_verify_result(ssl) == X509_V_OK &&
            TlsContext::negotiated_profile(ssl, state.context->profile()), "ModelNet authenticated PQ1 required");
    std::unique_ptr<X509, decltype(&X509_free)> cert(SSL_get1_peer_certificate(ssl), X509_free);
    require(cert && X509_get0_pubkey(cert.get()), "ModelNet peer certificate required");
    const auto* chain = SSL_get0_verified_chain(ssl);
    require(chain && sk_X509_num(chain) > 0, "ModelNet verified PQ certificate chain required");
    for (int i = 0; i < sk_X509_num(chain); ++i) {
        const auto* row = sk_X509_value(chain, i);
        require(X509_get0_pubkey(row) && EVP_PKEY_is_a(X509_get0_pubkey(row), "ML-DSA-44"),
                "ModelNet classical certificate chain rejected");
    }
    const int size = i2d_PUBKEY(X509_get0_pubkey(cert.get()), nullptr);
    require(size > 0 && size <= 65536, "ModelNet peer key encoding");
    Bytes der(size); auto* pos = der.data();
    require(i2d_PUBKEY(X509_get0_pubkey(cert.get()), &pos) == size, "ModelNet peer key encoding");
    binding->spki = state.provider->hash(Digest::Sha384, der);
    std::optional<Enrollment> peer;
    for (const auto& expected : state.allowed) {
        if (!endpoint.empty() && expected.endpoint != endpoint) continue;
        if (!constant_time_equal(expected.spki_sha384, binding->spki)) continue;
        for (const auto& now : state.current) {
            if (SameAuthority(expected, now) && now.revocation_epoch >= expected.revocation_epoch &&
                state.trust.permits(now, binding->spki, std::time(nullptr))) {
                require(!peer, "ambiguous ModelNet enrollment");
                peer = now;
            }
        }
    }
    require(peer.has_value(), "ModelNet peer is unknown, revoked, or unauthorized for endpoint");
    binding->peer = *peer;
    const auto scope = state.network + "|MODELNET|BTX-MODELNET|" + str(state.config,"profile");
    const auto scope_digest = state.provider->hash(Digest::Sha384, bytes_of(scope));
    binding->exporter.resize(48);
    constexpr char label[] = "EXPORTER-BTX-ModelNet-Enrollment-v1";
    require(SSL_export_keying_material(ssl, binding->exporter.data(), binding->exporter.size(), label,
            sizeof(label)-1, scope_digest.data(), scope_digest.size(), 1) == 1, "ModelNet session binding unavailable");
    lock.unlock();
    ExchangeBinding(ssl, binding->exporter);
    lock.lock();
    state.Reload();
    require(state.trust.permits(binding->peer, binding->spki, std::time(nullptr)), "ModelNet enrollment changed during handshake");
    binding->valid = true;
}
void Pq1ApprovedRuntime::Authorize(void* opaque)
{
    auto* ssl = static_cast<SSL*>(opaque);
    auto* binding = ssl ? static_cast<SessionBinding*>(SSL_get_ex_data(ssl, SessionIndex())) : nullptr;
    require(binding && binding->valid, "ModelNet enrollment authorization required before application data");
    try {
        std::lock_guard lock(m_impl->mutex);
        m_impl->Reload();
        require(m_impl->trust.permits(binding->peer, binding->spki, std::time(nullptr)),
                "ModelNet session expired, revoked, or superseded");
    } catch (...) { binding->valid = false; throw; }
}
bool Pq1ApprovedRuntime::AuthorizeIo(void* opaque, std::string& err)
{
    try {
        auto* ssl = static_cast<SSL*>(opaque);
        require(ssl, "missing TLS session");
        auto* runtime = static_cast<Pq1ApprovedRuntime*>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), ContextIndex()));
        if (runtime) runtime->Authorize(ssl);
        return true;
    } catch (const std::exception& e) { err = e.what(); return false; }
}
void SelectPq1ApprovedRuntime(const std::string& path)
{
    std::lock_guard lock(selection_mutex);
    if (path.empty()) {
        require(selection_path.empty(), "approved ModelNet runtime cannot be downgraded");
        if (!public_provider) {
            // The same bound as the approved runtime: one release is wrapped in
            // a single seal, so the provider must accept RELEASE_WRAP_MAX_BYTES.
            auto public_config = btx::cryptocore::Config::public_test();
            public_config.max_operation_bytes = RELEASE_WRAP_MAX_BYTES + 1024;
            auto candidate = std::make_shared<btx::cryptocore::Provider>(public_config);
            candidate->require_healthy();
            require(candidate->mode() == btx::cryptocore::Mode::PublicTest, "public ModelNet provider must stay unqualified");
            public_provider = std::move(candidate);
        }
        return;
    }
    require(selection_path.empty() || selection_path == path, "ModelNet runtime selection is immutable");
    if (selected_runtime) return;
    selection_path = path;
    try { selected_runtime = std::make_shared<Pq1ApprovedRuntime>(path); selection_error.clear(); }
    catch (const std::exception& e) { selection_error = e.what(); throw; }
}
std::shared_ptr<Pq1ApprovedRuntime> SelectedPq1ApprovedRuntime()
{
    std::lock_guard lock(selection_mutex);
    if (!selection_error.empty()) throw std::runtime_error(selection_error);
    return selected_runtime;
}
std::shared_ptr<btx::cryptocore::Provider> SelectedModelStorageProvider()
{
    auto runtime = SelectedPq1ApprovedRuntime();
    if (runtime) {
        runtime->QualifyStorage();
        return runtime->Provider();
    }
    std::lock_guard lock(selection_mutex);
    return public_provider;
}
void AuthorizeSelectedModelReleaseSecret(ByteView secret)
{
    if (auto runtime = SelectedPq1ApprovedRuntime()) runtime->AuthorizeReleaseSecret(secret);
}
} // namespace modelnet
#endif
