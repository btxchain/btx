// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_MODELNET_BRIDGE_H
#define BITCOIN_COMPUTENET_MODELNET_BRIDGE_H
#include <computenet/crypto.h>
#include <modelnet/verified_manifest.h>
#include <memory>

namespace computenet {
/** Request data must itself come from the admitted signed job/owner policy.
 *  This verifier grants no execution, wallet, upload or publication authority. */
struct ModelArtifactRequest {
    Id network_genesis{};
    std::string resource_uri;
    UniValue manifest;
    modelnet::Digest48 expected_manifest_sha384{};
    std::string staged_directory;
    Id runtime_artifact_sha256{};
    Id input_sha256{};
    Id policy_sha256{};
    std::uint64_t maximum_total_bytes{32ULL * 1024 * 1024 * 1024};
    std::size_t maximum_files{128};
};
struct ModelArtifactFile {
    std::string relative_path;
    std::uint64_t size_bytes{0};
    modelnet::Digest48 exported_file_sha384{};
    modelnet::Digest48 pieces_root{};
};
struct ModelArtifactBinding {
    Id binding_id{}, network_genesis{}, runtime_artifact_sha256{}, input_sha256{}, policy_sha256{};
    std::string resource_uri;
    modelnet::Digest48 native_model_id{}, native_artifact_id{}, canonical_manifest_sha384{};
    std::vector<ModelArtifactFile> files;
    bool execution_authorized{false}; // Always false; bytes are not a runtime grant.
};
/** Move-only read-only descriptor set. Call Recheck immediately before use and
 *  use DuplicateReadOnlyFd rather than reopening an untrusted path. Consumers
 *  requiring immutable model storage must provide a separately qualified
 *  read-only mount or sealed copy. This class does not claim host confidentiality. */
class VerifiedModelArtifact final {
public:
    ~VerifiedModelArtifact();
    VerifiedModelArtifact(VerifiedModelArtifact&&) noexcept;
    VerifiedModelArtifact& operator=(VerifiedModelArtifact&&) noexcept;
    VerifiedModelArtifact(const VerifiedModelArtifact&)=delete;
    VerifiedModelArtifact& operator=(const VerifiedModelArtifact&)=delete;
    const ModelArtifactBinding& Binding() const noexcept;
    void Recheck() const;
    int DuplicateReadOnlyFd(std::size_t index) const;
private:
    struct Impl;
    explicit VerifiedModelArtifact(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> m_impl;
    friend VerifiedModelArtifact VerifyModelArtifact(std::shared_ptr<CryptoContext>, const Id&, const ModelArtifactRequest&);
};
/** SHA-384 over length-bound canonical native ModelCore and ArtifactCore bytes,
 *  with a distinct ComputeNet manifest domain. This is not either native ID. */
modelnet::Digest48 ModelManifestDigest(const CryptoContext& crypto,const modelnet::VerifiedManifest& manifest);
VerifiedModelArtifact VerifyModelArtifact(std::shared_ptr<CryptoContext> crypto,
                                         const Id& expected_genesis,
                                         const ModelArtifactRequest& request);
} // namespace computenet
#endif
