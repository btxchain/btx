#pragma once
// Copyright (c) 2026 The BTX developers. MIT license.
// Windows owner and DACL checks for CryptoCore. A path is trusted when its
// owner SID is the current user, or an administrator SID when root_only is
// requested, and the DACL does not grant write to Everyone, Authenticated
// Users, or Builtin Users.
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <btx/cryptocore/types.hpp>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <array>
#include <cstddef>
#include <filesystem>
#include <iterator>
#include <string>
#include <vector>

namespace btx::cryptocore::wintrust {
inline void need(bool ok, ErrorCode code, const char* why) { if (!ok) throw CryptoError(code, why); }
inline std::vector<unsigned char> current_sid() {
    HANDLE token = nullptr;
    need(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token), ErrorCode::UnsafePath, "user token");
    struct Close { HANDLE h; ~Close() { if (h) CloseHandle(h); } } guard{token};
    DWORD need_bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &need_bytes);
    need(need_bytes > 0, ErrorCode::UnsafePath, "user token");
    std::vector<unsigned char> buf(need_bytes);
    need(GetTokenInformation(token, TokenUser, buf.data(), need_bytes, &need_bytes), ErrorCode::UnsafePath, "user token");
    auto* user = reinterpret_cast<TOKEN_USER*>(buf.data());
    DWORD len = GetLengthSid(user->User.Sid);
    std::vector<unsigned char> sid(len);
    need(CopySid(len, sid.data(), user->User.Sid), ErrorCode::UnsafePath, "user sid");
    return sid;
}
inline bool well_known(PSID sid, WELL_KNOWN_SID_TYPE kind) {
    std::array<unsigned char, SECURITY_MAX_SID_SIZE> storage{};
    DWORD len = SECURITY_MAX_SID_SIZE;
    return CreateWellKnownSid(kind, nullptr, storage.data(), &len) && EqualSid(sid, storage.data());
}
inline bool admin_sid(PSID sid) {
    return sid && (well_known(sid, WinLocalSystemSid) || well_known(sid, WinBuiltinAdministratorsSid));
}
inline std::uint32_t last_rid(PSID sid) {
    need(sid && IsValidSid(sid) && *GetSidSubAuthorityCount(sid) > 0, ErrorCode::UnsafePath, "owner sid");
    return *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1);
}
inline bool outsider_write(PACL dacl) {
    if (!dacl) return true;
    ACL_SIZE_INFORMATION size{};
    if (!GetAclInformation(dacl, &size, sizeof(size), AclSizeInformation)) return true;
    const WELL_KNOWN_SID_TYPE kinds[] = {WinWorldSid, WinAuthenticatedUserSid, WinBuiltinUsersSid};
    std::array<std::array<unsigned char, SECURITY_MAX_SID_SIZE>, 3> storage{};
    constexpr DWORD write_bits = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_DELETE_CHILD | GENERIC_WRITE | GENERIC_ALL | DELETE | WRITE_DAC | WRITE_OWNER;
    for (DWORD i = 0; i < size.AceCount; ++i) {
        LPVOID ace = nullptr;
        if (!GetAce(dacl, i, &ace) || !ace) return true;
        const auto type = static_cast<ACE_HEADER*>(ace)->AceType;
        PSID sid = nullptr;
        ACCESS_MASK mask = 0;
        if (type == ACCESS_ALLOWED_ACE_TYPE) {
            auto* allow = static_cast<ACCESS_ALLOWED_ACE*>(ace);
            sid = reinterpret_cast<PSID>(&allow->SidStart);
            mask = allow->Mask;
        } else if (type == ACCESS_ALLOWED_OBJECT_ACE_TYPE) {
            auto* allow = static_cast<ACCESS_ALLOWED_OBJECT_ACE*>(ace);
            // SID offset depends on Flags. With Flags 0 neither GUID is
            // present, so SidStart is the wrong address and a write grant
            // to Everyone would be missed.
            const auto* bytes = static_cast<const unsigned char*>(ace);
            const DWORD ace_size = static_cast<ACE_HEADER*>(ace)->AceSize;
            DWORD sid_off = static_cast<DWORD>(offsetof(ACCESS_ALLOWED_OBJECT_ACE, ObjectType));
            if (allow->Flags & ACE_OBJECT_TYPE_PRESENT) sid_off += sizeof(GUID);
            if (allow->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) sid_off += sizeof(GUID);
            if (ace_size < sid_off + 8) return true;
            sid = reinterpret_cast<PSID>(const_cast<unsigned char*>(bytes) + sid_off);
            if (!IsValidSid(sid)) return true;
            mask = allow->Mask;
        } else {
            continue;
        }
        for (int k = 0; k < 3; ++k) {
            DWORD len = SECURITY_MAX_SID_SIZE;
            if (!CreateWellKnownSid(kinds[k], nullptr, storage[static_cast<std::size_t>(k)].data(), &len)) return true;
            if (EqualSid(storage[static_cast<std::size_t>(k)].data(), sid) && (mask & write_bits)) return true;
        }
    }
    return false;
}
inline void require_owner(HANDLE file, bool root_only) {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    need(GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS,
         ErrorCode::UnsafePath, "file security unavailable");
    struct Free { PSECURITY_DESCRIPTOR p; ~Free() { if (p) LocalFree(p); } } guard{sd};
    const auto user = current_sid();
    const bool owned = root_only ? admin_sid(owner) : (owner && (EqualSid(owner, const_cast<unsigned char*>(user.data())) || admin_sid(owner)));
    need(owned && !outsider_write(dacl), ErrorCode::UnsafePath, "untrusted file owner or permissions");
}
inline HANDLE open_existing(const std::wstring& path) {
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    need(handle != INVALID_HANDLE_VALUE, ErrorCode::UnsafePath, "trusted path unavailable");
    return handle;
}
inline void walk(const std::filesystem::path& path, bool root_only, bool leaf_private) {
    need(path.is_absolute() && path.lexically_normal() == path, ErrorCode::UnsafePath, "absolute canonical path required");
    const auto wide = path.wstring();
    need(!(wide.size() >= 2 && wide[0] == L'\\' && wide[1] == L'\\'), ErrorCode::UnsafePath, "local path required");
    HANDLE current = open_existing(path.root_path().wstring());
    try {
        require_owner(current, root_only);
        std::wstring walked = path.root_path().wstring();
        const auto parts = path.relative_path();
        std::size_t index = 0;
        const auto count = std::distance(parts.begin(), parts.end());
        for (const auto& piece : parts) {
            ++index;
            auto part = piece.wstring();
            need(!part.empty() && part != L"." && part != L".." && part.find(L'\\') == std::wstring::npos, ErrorCode::UnsafePath, "unsafe path component");
            if (walked.empty() || walked.back() != L'\\') walked.push_back(L'\\');
            walked += part;
            HANDLE next = open_existing(walked);
            CloseHandle(current);
            current = next;
            BY_HANDLE_FILE_INFORMATION info{};
            need(GetFileInformationByHandle(current, &info), ErrorCode::UnsafePath, "trusted path");
            need((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0, ErrorCode::UnsafePath, "symlink rejected");
            const bool last = index == static_cast<std::size_t>(count);
            if (!last) need((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0, ErrorCode::UnsafePath, "trusted path");
            require_owner(current, root_only || (last && leaf_private) ? root_only : false);
            if (last && leaf_private) require_owner(current, false);
        }
    } catch (...) {
        CloseHandle(current);
        throw;
    }
    CloseHandle(current);
}
inline bool sid_rid_is(PSID sid, std::uint64_t rid) {
    if (rid == 0) return admin_sid(sid);
    if (!sid || last_rid(sid) != rid) return false;
    const auto user = current_sid();
    auto* owner_sid = static_cast<SID*>(sid);
    auto* user_sid = reinterpret_cast<SID*>(const_cast<unsigned char*>(user.data()));
    if (owner_sid->IdentifierAuthority.Value[5] != user_sid->IdentifierAuthority.Value[5]) return false;
    const auto owner_count = *GetSidSubAuthorityCount(sid);
    const auto user_count = *GetSidSubAuthorityCount(reinterpret_cast<PSID>(user_sid));
    if (owner_count != user_count || owner_count == 0) return false;
    for (DWORD i = 0; i + 1 < owner_count; ++i) {
        if (*GetSidSubAuthority(sid, i) != *GetSidSubAuthority(reinterpret_cast<PSID>(user_sid), i)) return false;
    }
    return true;
}
inline bool process_user_rid_is(DWORD pid, std::uint64_t rid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    need(process != nullptr, ErrorCode::UnsafePath, "policy peer process");
    struct CloseProcess { HANDLE h; ~CloseProcess() { if (h) CloseHandle(h); } } process_guard{process};
    HANDLE token = nullptr;
    need(OpenProcessToken(process, TOKEN_QUERY, &token), ErrorCode::UnsafePath, "policy peer token");
    struct CloseToken { HANDLE h; ~CloseToken() { if (h) CloseHandle(h); } } token_guard{token};
    DWORD need_bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &need_bytes);
    need(need_bytes > 0, ErrorCode::UnsafePath, "policy peer token");
    std::vector<unsigned char> buf(need_bytes);
    need(GetTokenInformation(token, TokenUser, buf.data(), need_bytes, &need_bytes), ErrorCode::UnsafePath, "policy peer token");
    auto* user = reinterpret_cast<TOKEN_USER*>(buf.data());
    return sid_rid_is(user->User.Sid, rid);
}
inline bool owner_rid_is(const std::filesystem::path& path, std::uint64_t rid) {
    HANDLE handle = open_existing(path.wstring());
    struct Close { HANDLE h; ~Close() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); } } guard{handle};
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    need(GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS,
         ErrorCode::UnsafePath, "owner sid unavailable");
    struct Free { PSECURITY_DESCRIPTOR p; ~Free() { if (p) LocalFree(p); } } hold{sd};
    return sid_rid_is(owner, rid);
}
inline Bytes read_file(const std::filesystem::path& path, std::size_t limit, bool root_only) {
    walk(path, root_only, false);
    HANDLE raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    need(raw != INVALID_HANDLE_VALUE, ErrorCode::UnsafePath, "trusted file unavailable");
    struct Close { HANDLE h; ~Close() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); } } guard{raw};
    require_owner(raw, root_only);
    LARGE_INTEGER size{};
    need(GetFileSizeEx(raw, &size) && size.QuadPart >= 0 && static_cast<std::uint64_t>(size.QuadPart) <= limit, ErrorCode::LimitExceeded, "trusted file size");
    Bytes data(static_cast<std::size_t>(size.QuadPart));
    std::size_t pos = 0;
    while (pos < data.size()) {
        DWORD got = 0;
        DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - pos, 1u << 20));
        need(ReadFile(raw, data.data() + pos, chunk, &got, nullptr) && got > 0, ErrorCode::CryptoFailure, "file truncated");
        pos += got;
    }
    return data;
}
}
#endif
