// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include <btx/cryptocore/provider.hpp>
#include <openssl/ssl.h>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>

namespace btx::cryptocore {
enum class Profile { Pq1, Pq1Approved, HighApproved };
const char* profile_id(Profile);
struct Enrollment {
    std::string organization, node, service, endpoint, application;
    Bytes spki_sha384;
    std::uint64_t credential_version{0}, revocation_epoch{0};
    std::int64_t not_before{0}, not_after{0};
    bool revoked{false};
};
// Filled only from authenticated local enrollment or verified signed credentials.
// TLS certificates never create entries. Updates must increase the organization epoch.
class TrustStore final {
public:
    void replace(const std::string& organization, std::uint64_t epoch, const std::vector<Enrollment>& entries);
    bool permits(const Enrollment& expected, ByteView observed_spki, std::int64_t now) const;
private:
    mutable std::shared_mutex mutex_;
    std::map<std::string,std::uint64_t> epochs_;
    std::map<std::string,Enrollment> entries_;
};
struct TlsConfig {
    Profile profile{Profile::Pq1Approved};
    std::string certificate_pem, private_key_pem, trust_roots_pem;
    // Deployment authority must approve the exact TLS construction separately.
    std::string tls_qualification_id;
};
class TlsContext final {
public:
    TlsContext(std::shared_ptr<Provider> provider, const TlsConfig& config);
    ~TlsContext();
    TlsContext(const TlsContext&) = delete;
    TlsContext& operator=(const TlsContext&) = delete;
    SSL_CTX* native_handle() const noexcept { return context_; }
    const std::shared_ptr<Provider>& provider() const { return provider_; }
    Profile profile() const { return profile_; }
    const std::string& qualification_id() const { return qualification_id_; }
    static bool negotiated_profile(SSL*, Profile);
private:
    std::shared_ptr<Provider> provider_;
    SSL_CTX* context_{nullptr};
    Profile profile_;
    std::string qualification_id_;
    std::string alpn_;
    static int select_alpn(SSL*, const unsigned char**, unsigned char*, const unsigned char*, unsigned int, void*);
};
struct ChannelEvidence {
    std::string profile, organization, node, service, endpoint, application;
    Bytes spki_sha384, exporter;
    std::uint64_t credential_version{0}, revocation_epoch{0};
    bool provider_approved{false};
};
// Owns SSL, not fd. The caller owns the socket lifetime. Each channel is single-threaded.
// Every frame rechecks enrollment/revocation; no application I/O before authorization.
// Any handshake/framing/authorization failure permanently closes this logical channel.
// A fresh socket and channel are required after failure; partial frames are never retried.
class TlsChannel final {
public:
    TlsChannel(std::shared_ptr<TlsContext>, std::shared_ptr<TrustStore>, Enrollment expected_peer,
               std::string network, int fd, bool server, std::chrono::milliseconds timeout = std::chrono::seconds(10));
    ~TlsChannel();
    TlsChannel(const TlsChannel&) = delete;
    TlsChannel& operator=(const TlsChannel&) = delete;
    // current_peer, when set, runs after TLS has verified the peer certificate
    // and before enrollment is checked. It returns the enrollment to check, so
    // authority published since construction applies to this handshake. It never
    // runs for a peer that does not hold a certificate under the trusted roots.
    void handshake(const std::function<Enrollment()>& current_peer = {});
    void send(ByteView frame);
    Bytes receive();
    void check_authorized() { authorize(); }
    const ChannelEvidence& evidence() const;
    SSL* native_handle() const noexcept { return ssl_; }
    // CryptoCore private framing is independent of existing public PQ1 framing.
    // Match the scoped custody API so a bounded 256-input native BCP package
    // does not fail simply because it arrived through the remote gateway.
    static constexpr std::size_t MAX_FRAME = 8 * 1024 * 1024;
private:
    std::shared_ptr<TlsContext> context_;
    std::shared_ptr<TrustStore> trust_;
    Enrollment expected_;
    std::string network_;
    SSL* ssl_{nullptr};
    int fd_;
    bool server_, authorized_{false}, handshake_started_{false};
    std::chrono::milliseconds timeout_;
    ChannelEvidence evidence_;
    void authorize();
    void wait_io(int result, std::chrono::steady_clock::time_point deadline);
    void write_all(ByteView, std::chrono::steady_clock::time_point);
    void read_all(std::span<std::uint8_t>, std::chrono::steady_clock::time_point);
};
}
