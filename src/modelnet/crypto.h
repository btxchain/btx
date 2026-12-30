// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MODELNET_CRYPTO_H
#define BITCOIN_MODELNET_CRYPTO_H

#include <modelnet/types.h>

#include <span.h>

#include <cstdint>
#include <string>
#include <vector>
#ifdef BTX_WITH_CRYPTOCORE
#include <btx/cryptocore/provider.hpp>
#endif

namespace modelnet {

/** Domain-separated SHA-384: SHA384(le16(len(name)) || name || le64(len(body)) || body). */
Digest48 DomainHash(const std::string& domain, Span<const unsigned char> body);

std::vector<unsigned char> HkdfSha384(Span<const unsigned char> ikm,
                                       Span<const unsigned char> salt,
                                       Span<const unsigned char> info,
                                       size_t length);

/** IETF XChaCha20-Poly1305 (24-byte nonce, 16-byte tag appended). */
bool XChaCha20Poly1305Encrypt(Span<const unsigned char> key,
                              Span<const unsigned char> nonce24,
                              Span<const unsigned char> aad,
                              Span<const unsigned char> plaintext,
                              std::vector<unsigned char>& ciphertext_and_tag);

bool XChaCha20Poly1305Decrypt(Span<const unsigned char> key,
                              Span<const unsigned char> nonce24,
                              Span<const unsigned char> aad,
                              Span<const unsigned char> ciphertext_and_tag,
                              std::vector<unsigned char>& plaintext);

Hash32 Sha256(Span<const unsigned char> data);

/** BTXENC2 envelope: magic "BTXENC2\\0" || nonce24 || XChaCha20-Poly1305(ct||tag).
 *  Key is HKDF-SHA384(secret32, info="BTX/ReleaseCipher/v1")[:32]. Never stores the secret. */
bool LooksLikeBtxEnc2(Span<const unsigned char> bytes);
/** WrapBtxEnc2 still takes a full plaintext span; callers must refuse larger objects. */
inline constexpr uint64_t RELEASE_WRAP_MAX_BYTES = 64ull * 1024 * 1024;
inline bool ReleaseWrapAllowed(uint64_t plaintext_bytes) { return plaintext_bytes <= RELEASE_WRAP_MAX_BYTES; }
/** BTXENC2 adds magic (8), nonce (24) and tag (16) bytes. */
inline constexpr uint64_t BTXENC2_OVERHEAD_BYTES = 8 + 24 + 16;
/** BTXENC3 adds header (48), nonce (12) and tag (16) bytes. */
inline constexpr uint64_t BTXENC3_OVERHEAD_BYTES = 48 + 12 + 16;
/** Largest plaintext whose BTXENC2 or BTXENC3 object can still be read back
 *  for unlock. A new release uses BTXENC3 once a CryptoCore storage provider
 *  is selected, so the bound uses the larger overhead. */
inline constexpr uint64_t RELEASE_PLAINTEXT_MAX_BYTES =
    RELEASE_WRAP_MAX_BYTES - (BTXENC3_OVERHEAD_BYTES > BTXENC2_OVERHEAD_BYTES ? BTXENC3_OVERHEAD_BYTES : BTXENC2_OVERHEAD_BYTES);
inline bool ReleasePlaintextAllowed(uint64_t plaintext_bytes) { return plaintext_bytes <= RELEASE_PLAINTEXT_MAX_BYTES; }
bool WrapBtxEnc2(Span<const unsigned char> secret32, Span<const unsigned char> plaintext,
                 std::vector<unsigned char>& wrapped, std::string& err);
bool UnwrapBtxEnc2(Span<const unsigned char> secret32, Span<const unsigned char> wrapped,
                    std::vector<unsigned char>& plaintext, std::string& err);

/** Versioned application envelopes. Unknown/truncated encrypted versions are
 * recognized as encrypted and fail closed; they never become plaintext. */
bool LooksLikeReleaseEnvelope(Span<const unsigned char> bytes);
bool LooksLikeBtxEnc3(Span<const unsigned char> bytes);
bool ApprovedReleaseStorageSelected();
bool WrapReleaseArtifact(Span<const unsigned char> secret32, Span<const unsigned char> plaintext,
                         std::vector<unsigned char>& wrapped, std::string& err);
bool UnwrapReleaseArtifact(Span<const unsigned char> secret32, Span<const unsigned char> wrapped,
                           std::vector<unsigned char>& plaintext, std::string& err);
#ifdef BTX_WITH_CRYPTOCORE
// BTXENC3\0 || salt32 || plaintext_length_be64 || nonce12 || ciphertext || tag16.
// The 48-byte header is authenticated. Each artifact uses a new random salt and
// HKDF-SHA384 key; GCM nonce generation occurs inside the selected provider.
bool WrapBtxEnc3(const btx::cryptocore::Provider&, Span<const unsigned char> secret32,
                 Span<const unsigned char> plaintext, std::vector<unsigned char>& wrapped, std::string& err);
bool UnwrapBtxEnc3(const btx::cryptocore::Provider&, Span<const unsigned char> secret32,
                   Span<const unsigned char> wrapped, std::vector<unsigned char>& plaintext, std::string& err);
// Explicit recovery conversion. Authenticates the old object first, emits only
// ciphertext, verifies the new object, and never changes the source or key seed.
bool MigrateBtxEnc2To3(const btx::cryptocore::Provider&, Span<const unsigned char> secret32,
                       Span<const unsigned char> old_wrapped, std::vector<unsigned char>& new_wrapped,
                       std::string& err);
#endif

} // namespace modelnet

#endif // BITCOIN_MODELNET_CRYPTO_H
