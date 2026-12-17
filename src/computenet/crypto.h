// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_CRYPTO_H
#define BITCOIN_COMPUTENET_CRYPTO_H
#include <computenet/protocol.h>
#include <btx/cryptocore/provider.hpp>
#include <memory>

namespace computenet {
// All digest, identity, random and signature operations are routed to the same
// qualified CryptoCore Provider. There is no alternate crypto implementation.
class CryptoContext final {
public:
    explicit CryptoContext(std::shared_ptr<btx::cryptocore::Provider> provider,
                           bool allow_public_test = false);
    Id Hash(std::span<const std::uint8_t> bytes) const;
    Id Identity(std::span<const std::uint8_t> public_key_der) const;
    Id RecordId(const Envelope& envelope) const;
    btx::cryptocore::Key GenerateIdentity() const;
    void Sign(Envelope& envelope, const btx::cryptocore::Key& key) const;
    void Verify(const Envelope& envelope, const Id& genesis,
                std::uint64_t now_ms, bool historical = false) const;
    bool IsPublicTest() const noexcept;
    std::shared_ptr<btx::cryptocore::Provider> Provider() const { return m_provider; }
private:
    std::shared_ptr<btx::cryptocore::Provider> m_provider;
    bool m_allow_public_test;
    void Check() const;
};
} // namespace computenet
#endif
