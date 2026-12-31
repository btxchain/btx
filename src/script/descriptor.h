// Copyright (c) 2018-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_DESCRIPTOR_H
#define BITCOIN_SCRIPT_DESCRIPTOR_H

#include <outputtype.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>

#include <array>
#include <optional>
#include <set>
#include <string_view>
#include <vector>

using ExtPubKeyMap = std::unordered_map<uint32_t, CExtPubKey>;
using PQPubKeyMap = std::unordered_map<uint32_t, std::vector<unsigned char>>;
using PQPubKeyExprMap = std::unordered_map<uint32_t, PQPubKeyMap>;

/** Cache for single descriptor's derived extended pubkeys */
class DescriptorCache {
private:
    /** Map key expression index -> map of (key derivation index -> xpub) */
    std::unordered_map<uint32_t, ExtPubKeyMap> m_derived_xpubs;
    /** Map key expression index -> parent xpub */
    ExtPubKeyMap m_parent_xpubs;
    /** Map key expression index -> last hardened xpub */
    ExtPubKeyMap m_last_hardened_xpubs;

    /** Map key expression index -> map of (key derivation index -> PQ pubkey bytes). */
    PQPubKeyExprMap m_pq_pubkeys_mldsa;
    PQPubKeyExprMap m_pq_pubkeys_slh;

public:
    /** Cache a parent xpub
     *
     * @param[in] key_exp_pos Position of the key expression within the descriptor
     * @param[in] xpub The CExtPubKey to cache
     */
    void CacheParentExtPubKey(uint32_t key_exp_pos, const CExtPubKey& xpub);
    /** Retrieve a cached parent xpub
     *
     * @param[in] key_exp_pos Position of the key expression within the descriptor
     * @param[out] xpub The CExtPubKey to get from cache
     */
    bool GetCachedParentExtPubKey(uint32_t key_exp_pos, CExtPubKey& xpub) const;
    /** Cache an xpub derived at an index
     *
     * @param[in] key_exp_pos Position of the key expression within the descriptor
     * @param[in] der_index Derivation index of the xpub
     * @param[in] xpub The CExtPubKey to cache
     */
    void CacheDerivedExtPubKey(uint32_t key_exp_pos, uint32_t der_index, const CExtPubKey& xpub);
    /** Retrieve a cached xpub derived at an index
     *
     * @param[in] key_exp_pos Position of the key expression within the descriptor
     * @param[in] der_index Derivation index of the xpub
     * @param[out] xpub The CExtPubKey to get from cache
     */
    bool GetCachedDerivedExtPubKey(uint32_t key_exp_pos, uint32_t der_index, CExtPubKey& xpub) const;
    /** Cache a last hardened xpub
     *
     * @param[in] key_exp_pos Position of the key expression within the descriptor
     * @param[in] xpub The CExtPubKey to cache
     */
    void CacheLastHardenedExtPubKey(uint32_t key_exp_pos, const CExtPubKey& xpub);
    /** Retrieve a cached last hardened xpub
     *
     * @param[in] key_exp_pos Position of the key expression within the descriptor
     * @param[out] xpub The CExtPubKey to get from cache
     */
    bool GetCachedLastHardenedExtPubKey(uint32_t key_exp_pos, CExtPubKey& xpub) const;

    /** Cache a PQ public key derived at an index.
     *
     * This enables ExpandFromCache() to compute P2MR scriptPubKeys without access
     * to private key material.
     */
    void CacheDerivedPQPubKey(PQAlgorithm algo, uint32_t key_exp_pos, uint32_t der_index, Span<const unsigned char> pubkey);

    /** Retrieve a cached PQ public key derived at an index. */
    bool GetCachedDerivedPQPubKey(PQAlgorithm algo, uint32_t key_exp_pos, uint32_t der_index, std::vector<unsigned char>& pubkey) const;

    /** Retrieve all cached parent xpubs */
    ExtPubKeyMap GetCachedParentExtPubKeys() const;
    /** Retrieve all cached derived xpubs */
    std::unordered_map<uint32_t, ExtPubKeyMap> GetCachedDerivedExtPubKeys() const;
    /** Retrieve all cached last hardened xpubs */
    ExtPubKeyMap GetCachedLastHardenedExtPubKeys() const;

    /** Retrieve all cached derived PQ pubkeys for the specified algorithm. */
    PQPubKeyExprMap GetCachedDerivedPQPubKeys(PQAlgorithm algo) const;

    /** Find the derivation index of a cached derived PQ pubkey, if it is cached. */
    std::optional<uint32_t> FindDerivedPQPubKeyIndex(PQAlgorithm algo, Span<const unsigned char> pubkey) const;

    /** Combine another DescriptorCache into this one.
     * Returns a cache containing the items from the other cache unknown to current cache
     */
    DescriptorCache MergeAndDiff(const DescriptorCache& other);
};

/** \brief Interface for parsed descriptor objects.
 *
 * Descriptors are strings that describe a set of scriptPubKeys, together with
 * all information necessary to solve them. By combining all information into
 * one, they avoid the need to separately import keys and scripts.
 *
 * Descriptors may be ranged, which occurs when the public keys inside are
 * specified in the form of HD chains (xpubs).
 *
 * Descriptors always represent public information - public keys and scripts -
 * but in cases where private keys need to be conveyed along with a descriptor,
 * they can be included inside by changing public keys to private keys (WIF
 * format), and changing xpubs by xprvs.
 *
 * Reference documentation about the descriptor language can be found in
 * doc/descriptors.md.
 */
struct Descriptor {
    virtual ~Descriptor() = default;

    /** Whether the expansion of this descriptor depends on the position. */
    virtual bool IsRange() const = 0;

    /** Whether this descriptor has all information about signing ignoring lack of private keys.
     *  This is true for all descriptors except ones that use `raw` or `addr` constructions. */
    virtual bool IsSolvable() const = 0;

    /** Convert the descriptor back to a string, undoing parsing. */
    virtual std::string ToString(bool compat_format=false) const = 0;

    /** Whether this descriptor will return one scriptPubKey or multiple (aka is or is not combo) */
    virtual bool IsSingleType() const = 0;

    /** Convert the descriptor to a private string. This fails if the provided provider does not have the relevant private keys. */
    virtual bool ToPrivateString(const SigningProvider& provider, std::string& out) const = 0;

    /** Convert the descriptor to a normalized string. Normalized descriptors have the xpub at the last hardened step. This fails if the provided provider does not have the private keys to derive that xpub. */
    virtual bool ToNormalizedString(const SigningProvider& provider, std::string& out, const DescriptorCache* cache = nullptr) const = 0;

    /** Expand a descriptor at a specified position.
     *
     * @param[in] pos The position at which to expand the descriptor. If IsRange() is false, this is ignored.
     * @param[in] provider The provider to query for private keys in case of hardened derivation.
     * @param[out] output_scripts The expanded scriptPubKeys.
     * @param[out] out Scripts and public keys necessary for solving the expanded scriptPubKeys (may be equal to `provider`).
     * @param[out] write_cache Cache data necessary to evaluate the descriptor at this point without access to private keys.
     */
    virtual bool Expand(int pos, const SigningProvider& provider, std::vector<CScript>& output_scripts, FlatSigningProvider& out, DescriptorCache* write_cache = nullptr) const = 0;

    /** Expand a descriptor at a specified position using cached expansion data.
     *
     * @param[in] pos The position at which to expand the descriptor. If IsRange() is false, this is ignored.
     * @param[in] read_cache Cached expansion data.
     * @param[out] output_scripts The expanded scriptPubKeys.
     * @param[out] out Scripts and public keys necessary for solving the expanded scriptPubKeys (may be equal to `provider`).
     */
    virtual bool ExpandFromCache(int pos, const DescriptorCache& read_cache, std::vector<CScript>& output_scripts, FlatSigningProvider& out) const = 0;

    /** Expand the private key for a descriptor at a specified position, if possible.
     *
     * @param[in] pos The position at which to expand the descriptor. If IsRange() is false, this is ignored.
     * @param[in] provider The provider to query for the private keys.
     * @param[out] out Any private keys available for the specified `pos`.
     */
    virtual void ExpandPrivate(int pos, const SigningProvider& provider, FlatSigningProvider& out) const = 0;

    /** Record cached PQ public keys whose descriptor key expressions have
     *  private signing material available. This must not derive a private key
     *  or enter a PQ signing implementation. */
    virtual void ExpandP2MRSigningKeyAvailability(
        int pos,
        const DescriptorCache& read_cache,
        std::set<std::vector<unsigned char>, ShortestVectorFirstComparator>& out) const {}

    /** @return The OutputType of the scriptPubKey(s) produced by this descriptor. Or nullopt if indeterminate (multiple or none) */
    virtual std::optional<OutputType> GetOutputType() const = 0;

    /** Get the size of the scriptPubKey for this descriptor. */
    virtual std::optional<int64_t> ScriptSize() const = 0;

    /** Get the maximum size of a satisfaction for this descriptor, in weight units.
     *
     * @param use_max_sig Whether to assume ECDSA signatures will have a high-r.
     */
    virtual std::optional<int64_t> MaxSatisfactionWeight(bool use_max_sig) const = 0;

    /** Get the maximum size number of stack elements for satisfying this descriptor. */
    virtual std::optional<int64_t> MaxSatisfactionElems() const = 0;

    /** Return all (extended) public keys for this descriptor, including any from subdescriptors.
     *
     * @param[out] pubkeys Any public keys
     * @param[out] ext_pubs Any extended public keys
     */
    virtual void GetPubKeys(std::set<CPubKey>& pubkeys, std::set<CExtPubKey>& ext_pubs) const = 0;

    /** Inject a PQ master seed into any PQHDPubkeyProviders in this descriptor tree.
     *
     *  After deserialization from the wallet DB, PQ-native descriptors contain only
     *  fingerprint-form providers (zero seed). This method walks the pubkey args and
     *  subdescriptors, injecting the real seed so keys can be derived.
     *
     *  @param[in] seed 32-byte PQ master seed
     */
    virtual void InjectPQSeed(Span<const unsigned char> seed) {}

    /** Extract PQ master seed from this descriptor's PQHDPubkeyProviders, if present.
     *
     *  Returns the 32-byte seed if any PQ-native HD provider in the tree has
     *  a loaded seed. Used during descriptor import to persist the seed
     *  separately from the fingerprint-only serialized form.
     *
     *  @return The seed bytes, or empty if no PQ seed is present.
     */
    virtual std::optional<std::array<unsigned char, 32>> ExtractPQSeed() const { return std::nullopt; }

    /** Extract ALL PQ seeds from this descriptor, keyed by fingerprint.
     *
     *  For multisig descriptors with multiple pqhd() providers (potentially
     *  using different seeds), this collects every unique {fingerprint, seed}
     *  pair so all can be persisted and later re-injected.
     */
    virtual std::vector<std::pair<std::array<unsigned char, 4>, std::array<unsigned char, 32>>> ExtractAllPQSeeds() const { return {}; }

    /** Inject a PQ seed into only the provider whose fingerprint matches.
     *
     *  Unlike InjectPQSeed() which injects into ALL seedless providers,
     *  this targets a specific provider. Used when restoring multisig
     *  descriptors that hold providers from different seeds.
     */
    virtual void InjectPQSeedByFingerprint(const std::array<unsigned char, 4>& fingerprint, Span<const unsigned char> seed) {}

    /** Wipe the PQ master seed from every PQHDPubkeyProvider in this descriptor tree.
     *
     *  The providers keep their fingerprints, so InjectPQSeed() or
     *  InjectPQSeedByFingerprint() can inject the seed again.
     */
    virtual void WipePQSeeds() {}
};

/** Parse a `descriptor` string. Included private keys are put in `out`.
 *
 * If the descriptor has a checksum, it must be valid. If `require_checksum`
 * is set, the checksum is mandatory - otherwise it is optional.
 *
 * If a parse error occurs, or the checksum is missing/invalid, or anything
 * else is wrong, an empty vector is returned.
 */
std::vector<std::unique_ptr<Descriptor>> Parse(const std::string& descriptor, FlatSigningProvider& out, std::string& error, bool require_checksum = false);

/** True for HASH160 `htlc_tx()`, legacy replayable `htlc()` and pre-0.34.13
 *  `htlc_sha256_legacy()` descriptors. Those remain parseable so an existing
 *  lock can be watched and spent. They must not be used to derive a new
 *  receive address or as an active wallet descriptor.
 */
bool DescriptorIsRecoveryOnlyHtlc(std::string_view descriptor);

/** True when descriptor contains a refund() whose locktime is a Unix timestamp
 *  ( >= 500000000 ) that is already <= now. Height locktimes and future
 *  timestamps return false. error is set when true. Checksum after '#' is ignored.
 */
bool HtlcRefundTimestampIsPast(std::string_view descriptor, int64_t now, std::string& error);

struct DescriptorParseOptions {
    /** Allow P2MR-only OP_SUCCESS opcodes inside tapscript descriptors (unsafe). */
    bool allow_p2tr_op_success{false};
    /** Apply the rules added for new HTLC descriptors in 0.34.13: refund()
     *  timeout of at least 1, distinct claim and refund keys. Loading a wallet
     *  sets this to false, so a descriptor imported by an older version (which
     *  accepted both) still loads and its coins stay visible. */
    bool new_descriptor_rules{true};
    /** 0.34.12 expanded htlc_sha256() to the claim leaf without the in-script
     *  length check. Set only while loading a wallet last written by that
     *  version, so the stored descriptor still watches the funded script.
     *  New descriptors leave this false and keep the length-checked leaf. */
    bool pre_03413_htlc_sha256{false};
};

std::vector<std::unique_ptr<Descriptor>> Parse(const std::string& descriptor, FlatSigningProvider& out, std::string& error, bool require_checksum, const DescriptorParseOptions& options);

/** Get the checksum for a `descriptor`.
 *
 * - If it already has one, and it is correct, return the checksum in the input.
 * - If it already has one that is wrong, return "".
 * - If it does not already have one, return the checksum that would need to be added.
 */
std::string GetDescriptorChecksum(const std::string& descriptor);

/**
 * Simple wrapper to add the checksum at the end of the descriptor
 */
std::string AddChecksum(const std::string& str);

/** Find a descriptor for the specified `script`, using information from `provider` where possible.
 *
 * A non-ranged descriptor which only generates the specified script will be returned in all
 * circumstances.
 *
 * For public keys with key origin information, this information will be preserved in the returned
 * descriptor.
 *
 * - If all information for solving `script` is present in `provider`, a descriptor will be returned
 *   which is IsSolvable() and encapsulates said information.
 * - Failing that, if `script` corresponds to a known address type, an "addr()" descriptor will be
 *   returned (which is not IsSolvable()).
 * - Failing that, a "raw()" descriptor is returned.
 */
std::unique_ptr<Descriptor> InferDescriptor(const CScript& script, const SigningProvider& provider);

/** Infer an mr() descriptor for a P2MR output from the leaves the provider knows.
 *
 * Returns nullptr when a leaf has no expression, or when the result does not
 * expand to the same script. This is separate from InferDescriptor() because an
 * ML-DSA key alone takes 2,624 characters, which is too much for RPCs that list
 * a descriptor per coin.
 */
std::unique_ptr<Descriptor> InferP2MRDescriptor(const CScript& script, const SigningProvider& provider);

/** Unique identifier that may not change over time, unless explicitly marked as not backwards compatible.
*   This is not part of BIP 380, not guaranteed to be interoperable and should not be exposed to the user.
*/
uint256 DescriptorID(const Descriptor& desc);

/** The ID 0.34.12/0.34.13 gave an mr() descriptor with 3 or more leaves: the
 *  hash of its flat "mr(A,B,C)" rendering. nullopt when the rendering has no
 *  brace tree (the ID did not change). Used only to load such wallets. */
std::optional<uint256> LegacyFlatMRDescriptorID(const Descriptor& desc);

/** True when id is the descriptor id 0.34.12 stored for this mr() before
 *  htlc_sha256() grew an in-script length check. The current descriptor must
 *  already render htlc_sha256_legacy(). Flat 3-leaf renderings are included. */
bool DescriptorMatchesStoredPre03413HtlcID(const Descriptor& desc, const uint256& id);

#endif // BITCOIN_SCRIPT_DESCRIPTOR_H
