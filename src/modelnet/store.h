// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MODELNET_STORE_H
#define BITCOIN_MODELNET_STORE_H

#include <modelnet/types.h>
#include <span.h>
#include <util/fs.h>

#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace modelnet {

constexpr uint64_t MAX_FILE_BYTES = uint64_t{4} << 40;

bool IsPortableRelPath(const std::string& path, std::string& err);

Digest48 ChunkLeaf(uint64_t index, Span<const unsigned char> piece);
Digest48 ChunkPad(uint64_t index);
Digest48 ChunkNode(const Digest48& left, const Digest48& right);
Digest48 EmptyFileRoot();

std::vector<std::vector<Digest48>> BuildChunkTree(Span<const unsigned char> file);
bool VerifyPiece(const Digest48& root, uint64_t file_size, uint64_t index,
                  Span<const unsigned char> piece,
                  const std::vector<Digest48>& siblings);
std::vector<Digest48> PieceProof(const std::vector<std::vector<Digest48>>& rows, uint64_t index);

struct FileEntry {
    std::string path;
    FileRole role{FileRole::WEIGHTS};
    uint64_t size{0};
    Digest48 sha384;
    Digest48 pieces_root;
};

struct StoreQuota {
    uint64_t max_bytes{0};
    uint64_t used_bytes{0};
};

struct PieceIndex {
    uint64_t file_size{0};
    Digest48 pieces_root;
    std::vector<Digest48> leaves; // power-of-two padded width
};

std::vector<std::vector<Digest48>> BuildChunkTreeFromLeaves(const std::vector<Digest48>& padded_leaves);

bool FileBytesMatchSha384(const fs::path& path, uint64_t file_size, const Digest48& expected_sha384);

/** Filesystem model store. Never under wallet/chainstate/blocks. */
class ModelStore {
    fs::path m_root;
    /**
     * Guards m_quota. A put renames its piece into place and counts it under this lock, and
     * DeletePiece, RemoveArtifact and RecountUsed hold it too, so those calls keep used_bytes
     * exact when they overlap. RenameArtifact and RepairLocalImportPiece do not take it; the
     * catalog calls them under its own lock. Nothing done under it takes another lock.
     */
    mutable std::mutex m_mu;
    StoreQuota m_quota;
    std::set<std::string> m_pinned;

public:
    explicit ModelStore(fs::path root, uint64_t quota_bytes);
    const fs::path& Root() const { return m_root; }
    uint64_t QuotaBytes() const;
    bool PutVerifiedPiece(const Digest48& artifact, uint32_t file_index, uint32_t piece_index,
                           Span<const unsigned char> bytes, const Digest48& expected_leaf, std::string& err);
    /** Replace a same-sized damaged piece using bytes from a verified local import. */
    bool RepairLocalImportPiece(const Digest48& artifact, uint32_t file_index, uint32_t piece_index,
                                Span<const unsigned char> bytes, const Digest48& expected_leaf,
                                std::string& err);
    bool GetPiece(const Digest48& artifact, uint32_t file_index, uint32_t piece_index,
                  std::vector<unsigned char>& out, std::string& err) const;
    bool HasPiece(const Digest48& artifact, uint32_t file_index, uint32_t piece_index) const;
    bool DeletePiece(const Digest48& artifact, uint32_t file_index, uint32_t piece_index, std::string& err);
    bool SavePieceIndex(const Digest48& artifact, uint32_t file_index, const PieceIndex& idx, std::string& err);
    bool LoadPieceIndex(const Digest48& artifact, uint32_t file_index, PieceIndex& idx, std::string& err) const;
    bool SavePieceProof(const Digest48& artifact, uint32_t file_index, uint32_t piece_index,
                         uint64_t file_size, const Digest48& pieces_root,
                         const std::vector<Digest48>& siblings, std::string& err);
    bool LoadPieceProof(const Digest48& artifact, uint32_t file_index, uint32_t piece_index,
                         uint64_t& file_size, Digest48& pieces_root,
                         std::vector<Digest48>& siblings, std::string& err) const;
    bool RenameArtifact(const Digest48& from, const Digest48& to, std::string& err);
    bool Pin(const Digest48& model_id, std::string& err);
    bool Unpin(const Digest48& model_id);
    bool IsPinned(const Digest48& model_id) const;
    /**
     * Size of the .piece files under artifacts/. Exact across overlapping puts, deletes,
     * artifact removals and recounts made through this object; after changing that tree
     * directly, call RecountUsed().
     */
    uint64_t UsedBytes() const;
    void SetQuotaBytes(uint64_t bytes);
    void RecountUsed();
    /** Bytes of the committed pieces of one artifact, as UsedBytes() counts them. */
    uint64_t ArtifactBytes(const Digest48& artifact) const;
    bool RemoveArtifact(const Digest48& artifact, std::string& err);
    void EvictUnpinned();
    bool ListCommittedPieces(const Digest48& artifact, uint32_t file_index, std::vector<uint32_t>& out) const;
    int64_t PieceMtime(const Digest48& artifact, uint32_t file_index, uint32_t piece_index) const;
    /**
     * Concatenate verified pieces into dest and require SHA-384(file) == expected.
     * Skips rewrite when dest already matches. Never follows a symlink dest.
     * When prefer_link is a regular file with the same digest, hardlink it instead
     * of concatenating pieces (checkout does not double disk when the import source remains).
     */
    bool MaterializeFile(const Digest48& artifact, uint32_t file_index, uint64_t file_size,
                         const Digest48& expected_sha384, const fs::path& dest, std::string& err,
                         const fs::path& prefer_link = {}) const;
};

} // namespace modelnet

#endif // BITCOIN_MODELNET_STORE_H
