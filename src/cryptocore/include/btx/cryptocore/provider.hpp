// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#pragma once
#include <btx/cryptocore/types.hpp>
#include <openssl/types.h>
#include <array>
#include <memory>
#include <functional>
#include <string>
#include <vector>

namespace btx::cryptocore {
enum class Mode { PublicTest, Approved };
enum class Algorithm { MlDsa44, MlDsa87, SlhDsaShake128s, MlKem768, MlKem1024 };
enum class Digest { Sha256, Sha384, Sha512 };
enum class KeyOrigin { Generated, ImportedUnqualified, ImportedApproved };
const char* algorithm_name(Algorithm algorithm);
Algorithm algorithm_from_name(const std::string& name);
const char* digest_name(Digest digest);
struct Config {
    Mode mode{Mode::Approved};
    // A flattened openssl-fipsinstall file. Only a [fips_sect] section is accepted.
    // No includes, variables, provider modules or disabled checks are permitted.
    std::string integrity_config_file;
    std::string module_file;
    std::string expected_module_sha256;
    std::string expected_config_sha256;
    std::string expected_provider_version{"3.5.9"};
    // uname system|release|machine, explicitly matched at startup.
    std::string expected_operating_environment;
    // Identifier of the separately authenticated deployment qualification record.
    std::string deployment_qualification_id;
    std::size_t max_operation_bytes{16 * 1024 * 1024};
    // Positive identification of an installed exact module is still independent of product validation.
    static Config public_test();
};
struct ProviderEvidence {
    Mode mode{Mode::PublicTest};
    std::string provider_name;
    std::string provider_version;
    std::string library_version;
    std::string module_sha256;
    std::string config_sha256;
    std::string operating_environment;
    std::string deployment_qualification_id;
    bool initialization_self_tests_passed{false};
    bool approved_property_selection{false};
};
struct Capability {
    std::string name;
    bool available{false};
    bool approved_context{false};
};
namespace detail { struct ProviderState; }
class Key final {
public:
    Key() = default;
    ~Key();
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    Key(Key&&) noexcept;
    Key& operator=(Key&&) noexcept;
    EVP_PKEY* native_handle() const noexcept { return key_; }
    Algorithm algorithm() const noexcept { return algorithm_; }
    KeyOrigin origin() const noexcept { return origin_; }
    bool has_private() const noexcept { return has_private_; }
    bool valid() const noexcept { return key_ != nullptr; }
    void destroy() noexcept;
private:
    friend class Provider;
    Key(std::shared_ptr<detail::ProviderState> state, EVP_PKEY* key, Algorithm algorithm, KeyOrigin origin, bool priv);
    // State outlives key; unload/free only after all dependent keys and sessions are gone.
    std::shared_ptr<detail::ProviderState> state_;
    EVP_PKEY* key_{nullptr};
    Algorithm algorithm_{Algorithm::MlDsa44};
    KeyOrigin origin_{KeyOrigin::ImportedUnqualified};
    bool has_private_{false};
};
struct Encapsulation { Bytes ciphertext; Secret shared_secret; };
struct AeadBox {
    std::array<std::uint8_t,12> nonce{};
    Bytes ciphertext;
    std::array<std::uint8_t,16> tag{};
};
class Provider final {
public:
    explicit Provider(const Config& config);
    ~Provider();
    Provider(const Provider&) = delete;
    Provider& operator=(const Provider&) = delete;
    Provider(Provider&&) noexcept;
    Provider& operator=(Provider&&) noexcept;
    OSSL_LIB_CTX* libctx() const noexcept;
    const char* properties() const noexcept;
    Mode mode() const noexcept;
    const ProviderEvidence& evidence() const noexcept;
    std::vector<Capability> capabilities() const;
    bool healthy() const noexcept;
    void require_healthy() const;
    void self_test() const;
    // Used by boundary integrations to latch a failed external approved-service indicator.
    void fail_closed() const noexcept;
    static std::string operating_environment();

    Secret random(std::size_t size) const;
    Key generate_key(Algorithm algorithm) const;
    Key import_public_der(Algorithm algorithm, ByteView der) const;
    Key import_private_der(Algorithm algorithm, ByteView der, KeyOrigin origin) const;
    Key import_public_raw(Algorithm algorithm, ByteView raw) const;
    Key import_private_raw(Algorithm algorithm, ByteView raw, KeyOrigin origin) const;
    Bytes export_public_der(const Key& key) const;
    Secret export_private_der(const Key& key) const;
    Bytes export_public_raw(const Key& key) const;
    Secret export_private_raw(const Key& key) const;
    // Pure FIPS 204/205 only; context is encoded by provider, never pre-added by caller.
    // Historical encodings stay in existing consensus verifier, outside this interface.
    Bytes sign(const Key& key, ByteView message, ByteView context = {}) const;
    bool verify(const Key& key, ByteView message, ByteView signature, ByteView context = {}) const;
    Encapsulation encapsulate(const Key& public_key) const;
    Secret decapsulate(const Key& private_key, ByteView ciphertext) const;
    Bytes hash(Digest digest, ByteView input) const;
    // Bounded-memory hashing for release binaries and authenticated migration.
    // Reader returns 0 at EOF, or throws on I/O failure. No native hash fallback.
    Bytes hash_stream(Digest digest,
        const std::function<std::size_t(std::span<std::uint8_t>)>& reader,
        std::uint64_t maximum_bytes) const;
    Bytes hmac(Digest digest, ByteView key, ByteView input) const;
    Secret hkdf(Digest digest, ByteView ikm, ByteView salt, ByteView info, std::size_t length) const;
    Secret pbkdf2(ByteView password, ByteView salt, std::uint64_t iterations, std::size_t length = 32) const;
    // GCM encrypt IV is generated INSIDE the cipher provider. Caller cannot inject one.
    AeadBox seal(ByteView key32, ByteView plaintext, ByteView aad) const;
    Secret open(ByteView key32, const AeadBox& box, ByteView aad) const;
    Bytes wrap_key(ByteView kek32, ByteView key_material) const;
    Secret unwrap_key(ByteView kek32, ByteView wrapped) const;
private:
    std::shared_ptr<detail::ProviderState> state_;
    void check_key(const Key& key, bool private_required) const;
    void check_size(std::size_t size) const;
};
}
