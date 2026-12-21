// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <btx/cryptocore/build_identity.hpp>
#if defined(__linux__) || defined(__APPLE__) || defined(_WIN32)
#include <openssl/ssl.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <map>
#include <mutex>
#include <set>
#include <string_view>
#endif
#if defined(__linux__) || defined(__APPLE__)
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/sysmacros.h>
#endif
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif
#if defined(_WIN32)
#include "win_trust.hpp"
#include <psapi.h>
#endif

namespace btx::cryptocore {
namespace {
void check(bool ok, const char* why) { if (!ok) throw CryptoError(ErrorCode::Integrity, why); }
#if defined(__linux__)
struct File { int n; explicit File(int fd):n(fd){} ~File(){if(n>=0)close(n);} };
std::string hex(ByteView b) {
    constexpr char digits[]="0123456789abcdef"; std::string out; out.reserve(b.size()*2);
    for (auto c:b) { out.push_back(digits[c>>4]); out.push_back(digits[c&15]); } return out;
}
std::string canonical_path(const std::string& input) {
    check(!input.empty() && input[0]=='/', "build object path must be absolute");
    std::error_code ec; auto result=std::filesystem::canonical(input,ec);
    check(!ec && result.is_absolute(), "build object is unavailable"); return result.string();
}
BuildFile identify(const Provider& provider, const char* role, const std::string& path,
                   bool root_only, const struct stat* running_executable=nullptr) {
    const std::filesystem::path p(path);
    File current(open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC)); check(current.n>=0,"build path root");
    for (const auto& item:p.parent_path().relative_path()) {
        int next=openat(current.n,item.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        check(next>=0,"build path directory"); close(current.n); current.n=next;
        struct stat st{}; check(fstat(current.n,&st)==0 &&
            (!root_only || (!(st.st_mode&0022) && st.st_uid==0)),"unsafe build directory");
    }
    File f(openat(current.n,p.filename().c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
    check(f.n>=0,"build file unavailable"); struct stat before{},after{};
    check(fstat(f.n,&before)==0 && S_ISREG(before.st_mode) && before.st_nlink==1 &&
          (!root_only || (!(before.st_mode&0022) && before.st_uid==0)) &&
          before.st_size>0 && before.st_size<=512ll*1024*1024,"unsafe build file");
    // The qualified Linux layout consists of one native ELF executable and
    // two independently mapped ELF shared libraries. A static link, PLT alias
    // or interpreter script must not be mislabeled as three qualified objects.
    std::array<unsigned char,64> elf{};
    check(pread(f.n,elf.data(),elf.size(),0)==static_cast<ssize_t>(elf.size()) &&
          elf[0]==0x7f && elf[1]=='E' && elf[2]=='L' && elf[3]=='F' &&
          (elf[4]==1 || elf[4]==2) && (elf[5]==1 || elf[5]==2) && elf[6]==1,
          "qualified build object must be native ELF");
    const unsigned type=elf[5]==1 ? elf[16]|(unsigned(elf[17])<<8) :
                                  (unsigned(elf[16])<<8)|elf[17];
    check(std::string_view(role)=="application" ? type==2 || type==3 : type==3,
          "qualified cryptographic libraries must be ELF shared objects");
    if(running_executable) check(before.st_dev==running_executable->st_dev && before.st_ino==running_executable->st_ino,
                                 "running executable was replaced");
    auto unchanged=[](const struct stat& a,const struct stat& b){return
        a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_size==b.st_size && a.st_uid==b.st_uid &&
        a.st_gid==b.st_gid && a.st_mode==b.st_mode && a.st_nlink==b.st_nlink &&
        a.st_mtim.tv_sec==b.st_mtim.tv_sec && a.st_mtim.tv_nsec==b.st_mtim.tv_nsec &&
        a.st_ctim.tv_sec==b.st_ctim.tv_sec && a.st_ctim.tv_nsec==b.st_ctim.tv_nsec;};
    struct Cached {struct stat st;std::string digest;};
    static std::mutex cache_mutex;static std::map<std::string,Cached> cache;
    const auto cache_key=path+"|"+provider.evidence().module_sha256+"|"+provider.evidence().library_version;
    {std::lock_guard lock(cache_mutex);auto found=cache.find(cache_key);
        if(found!=cache.end()&&unchanged(found->second.st,before)){provider.require_healthy();return {role,path,found->second.digest};}}
    std::uint64_t total=0;
    auto digest=provider.hash_stream(Digest::Sha384,[&](std::span<std::uint8_t> buffer){
        ssize_t n;do{n=read(f.n,buffer.data(),buffer.size());}while(n<0&&errno==EINTR);
        check(n>=0,"build file read failed");total+=n;return static_cast<std::size_t>(n);
    },512ull*1024*1024);
    check(total==static_cast<std::uint64_t>(before.st_size) && fstat(f.n,&after)==0 &&
          before.st_dev==after.st_dev && before.st_ino==after.st_ino && before.st_size==after.st_size &&
          before.st_mtim.tv_sec==after.st_mtim.tv_sec && before.st_mtim.tv_nsec==after.st_mtim.tv_nsec &&
          before.st_ctim.tv_sec==after.st_ctim.tv_sec && before.st_ctim.tv_nsec==after.st_ctim.tv_nsec,
          "build file changed during verification");
    auto digest_hex=hex(digest);
    {std::lock_guard lock(cache_mutex);if(cache.size()>128)cache.clear();cache[cache_key]={after,digest_hex};}
    return {role,path,digest_hex};
}
std::string library_path(const void* symbol) {
    Dl_info info{}; check(dladdr(symbol,&info)!=0 && info.dli_fname,"loaded cryptographic library not identifiable");
    return canonical_path(info.dli_fname);
}
struct stat loaded_inode(const void* symbol){
    // Bind the mapped object inode as well as the path. Replacing a library on
    // disk must not let an old process inherit the replacement's qualification.
    std::ifstream maps("/proc/self/maps");check(maps.good(),"loaded library map unavailable");
    std::string line;const auto address=reinterpret_cast<std::uintptr_t>(symbol);
    while(std::getline(maps,line)){
        unsigned long long first=0,last=0,inode=0;unsigned int major_number=0,minor_number=0;
        char permissions[5]{};unsigned long long offset=0;
        if(std::sscanf(line.c_str(),"%llx-%llx %4s %llx %x:%x %llu",&first,&last,permissions,&offset,&major_number,&minor_number,&inode)==7&&address>=first&&address<last){
            check(inode!=0,"cryptographic library is not file backed");struct stat st{};st.st_ino=inode;st.st_dev=makedev(major_number,minor_number);return st;
        }
    }throw CryptoError(ErrorCode::Integrity,"cryptographic symbol is not in a loaded file");
}
#endif
#if defined(__APPLE__)
struct FileGuard { int n; explicit FileGuard(int fd):n(fd){} ~FileGuard(){if(n>=0)close(n);} };
std::string hex_bytes(ByteView b) {
    constexpr char digits[]="0123456789abcdef"; std::string out; out.reserve(b.size()*2);
    for (auto c:b) { out.push_back(digits[c>>4]); out.push_back(digits[c&15]); } return out;
}
std::string apple_canonical(const std::string& input) {
    check(!input.empty() && input[0]=='/', "build object path must be absolute");
    std::error_code ec; auto result=std::filesystem::canonical(input,ec);
    check(!ec && result.is_absolute(), "build object is unavailable"); return result.string();
}
BuildFile apple_identify(const Provider& provider, const char* role, const std::string& path, bool require_root) {
    const auto canonical=apple_canonical(path);
    const std::filesystem::path p(canonical);
    check(p.is_absolute() && p.lexically_normal()==p, "build object path must be absolute");
    FileGuard current(open("/", O_RDONLY|O_DIRECTORY|O_CLOEXEC));
    check(current.n>=0, "build path root");
    for (const auto& item:p.parent_path().relative_path()) {
        check(item!="." && item!="..", "build path directory");
        int next=openat(current.n,item.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        check(next>=0,"build path directory"); close(current.n); current.n=next;
        if (require_root) {
            struct stat dir{};
            check(fstat(current.n,&dir)==0 && !(dir.st_mode&0022) && dir.st_uid==0, "unsafe build directory");
        }
    }
    FileGuard opened(openat(current.n, p.filename().c_str(), O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
    check(opened.n>=0, "build file unavailable");
    struct stat before{}, after{};
    check(fstat(opened.n,&before)==0 && S_ISREG(before.st_mode) && before.st_nlink==1 &&
          before.st_size>0 && before.st_size<=512ll*1024*1024, "unsafe build file");
    if (require_root) check(before.st_uid==0 && !(before.st_mode&0022), "approved macOS object must be root-owned");
    std::array<unsigned char,4> magic{};
    check(pread(opened.n,magic.data(),magic.size(),0)==static_cast<ssize_t>(magic.size()), "build object header unavailable");
    const bool macho=magic==std::array<unsigned char,4>{0xcf,0xfa,0xed,0xfe} ||
                      magic==std::array<unsigned char,4>{0xca,0xfe,0xba,0xbe} ||
                      magic==std::array<unsigned char,4>{0xfe,0xed,0xfa,0xcf};
    check(macho, "qualified macOS build object must be Mach-O");
    if (lseek(opened.n,0,SEEK_SET)<0) check(false, "build file rewind failed");
    std::uint64_t total=0;
    auto digest=provider.hash_stream(Digest::Sha384,[&](std::span<std::uint8_t> buffer){
        ssize_t n;do{n=read(opened.n,buffer.data(),buffer.size());}while(n<0&&errno==EINTR);
        check(n>=0,"build file read failed");total+=static_cast<std::uint64_t>(n);return static_cast<std::size_t>(n);
    },512ull*1024*1024);
    check(total==static_cast<std::uint64_t>(before.st_size) && fstat(opened.n,&after)==0 &&
          before.st_dev==after.st_dev && before.st_ino==after.st_ino && before.st_size==after.st_size,
          "build file changed during verification");
    return {role, canonical, hex_bytes(digest)};
}
std::string apple_library(const void* symbol) {
    Dl_info info{}; check(dladdr(symbol,&info)!=0 && info.dli_fname, "loaded cryptographic library not identifiable");
    return apple_canonical(info.dli_fname);
}
#endif
}
BuildIdentity capture_build_identity(const Provider& provider,bool require_root) {
#if defined(__APPLE__)
    for (auto* name:{"DYLD_INSERT_LIBRARIES","DYLD_LIBRARY_PATH","DYLD_FRAMEWORK_PATH","DYLD_FALLBACK_LIBRARY_PATH","DYLD_FALLBACK_FRAMEWORK_PATH","DYLD_IMAGE_SUFFIX"})
        check(!std::getenv(name) || !*std::getenv(name), "uncontrolled dynamic-loader environment");
    std::array<char,8192> raw{}; uint32_t raw_size=static_cast<uint32_t>(raw.size());
    check(_NSGetExecutablePath(raw.data(),&raw_size)==0, "executable identity unavailable");
    BuildIdentity identity{provider.evidence().library_version,{}};
    identity.files.push_back(apple_identify(provider,"application",raw.data(),require_root));
    identity.files.push_back(apple_identify(provider,"libcrypto",apple_library(reinterpret_cast<const void*>(&OpenSSL_version)),require_root));
    identity.files.push_back(apple_identify(provider,"libssl",apple_library(reinterpret_cast<const void*>(&TLS_method)),require_root));
    check(identity.files[0].path!=identity.files[1].path && identity.files[0].path!=identity.files[2].path &&
          identity.files[1].path!=identity.files[2].path, "qualified macOS layout requires distinct application, libcrypto and libssl");
    return identity;
#elif defined(_WIN32)
    check(!GetEnvironmentVariableA("OPENSSL_CONF", nullptr, 0) && !GetEnvironmentVariableA("OPENSSL_MODULES", nullptr, 0), "uncontrolled cryptographic loader environment");
    std::wstring executable(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    check(n > 0 && n < executable.size(), "executable identity unavailable");
    executable.resize(n);
    auto identify = [&](const char* role, const std::wstring& path) {
        auto bytes = wintrust::read_file(std::filesystem::path(path), 512ull * 1024 * 1024, require_root);
        auto digest = provider.hash(Digest::Sha384, bytes);
        std::string hex; hex.reserve(digest.size() * 2);
        static constexpr char digits[] = "0123456789abcdef";
        for (auto b : digest) { hex.push_back(digits[b >> 4]); hex.push_back(digits[b & 15]); }
        auto utf8 = std::filesystem::path(path).u8string();
        return BuildFile{role, std::string(reinterpret_cast<const char*>(utf8.data()), utf8.size()), hex};
    };
    auto module_path = [](const void* symbol) {
        HMODULE module = nullptr;
        check(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                  reinterpret_cast<LPCSTR>(symbol), &module), "loaded cryptographic library not identifiable");
        std::wstring path(32768, L'\0');
        DWORD got = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
        check(got > 0 && got < path.size(), "loaded cryptographic library path unavailable");
        path.resize(got);
        return path;
    };
    BuildIdentity identity{provider.evidence().library_version, {}};
    identity.files.push_back(identify("application", executable));
    auto crypto = module_path(reinterpret_cast<const void*>(&OpenSSL_version));
    auto ssl = module_path(reinterpret_cast<const void*>(&TLS_method));
    identity.files.push_back(identify("libcrypto", crypto));
    identity.files.push_back(identify("libssl", ssl));
    check(identity.files[0].path != identity.files[1].path && identity.files[0].path != identity.files[2].path &&
          identity.files[1].path != identity.files[2].path, "qualified Windows layout requires distinct application, libcrypto and libssl");
    return identity;
#elif defined(__linux__)
    // A service is launched by the authenticated release launcher/systemd, with
    // a controlled environment. Refuse loader injection settings at the boundary.
    for(auto* name:{"LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH","LD_ORIGIN_PATH"})
        check(!std::getenv(name) || !*std::getenv(name),"uncontrolled dynamic-loader environment");
    File running(open("/proc/self/exe",O_RDONLY|O_CLOEXEC)); struct stat running_stat{};
    check(running.n>=0 && fstat(running.n,&running_stat)==0,"running executable unavailable");
    std::array<char,8192> path{}; auto n=readlink("/proc/self/exe",path.data(),path.size());
    check(n>0 && static_cast<std::size_t>(n)<path.size(),"executable identity unavailable");
    const auto executable=canonical_path(std::string(path.data(),n));
    BuildIdentity identity{provider.evidence().library_version,{}};
    identity.files.push_back(identify(provider,"application",executable,require_root,&running_stat));
    const auto crypto_inode=loaded_inode(reinterpret_cast<const void*>(&OpenSSL_version));
    const auto ssl_inode=loaded_inode(reinterpret_cast<const void*>(&TLS_method));
    const auto same_object=[](const struct stat& a,const struct stat& b){
        return a.st_dev==b.st_dev && a.st_ino==b.st_ino;
    };
    check(!same_object(running_stat,crypto_inode) && !same_object(running_stat,ssl_inode) &&
          !same_object(crypto_inode,ssl_inode),
          "qualified Linux layout requires distinct application, libcrypto and libssl mappings");
    identity.files.push_back(identify(provider,"libcrypto",library_path(reinterpret_cast<const void*>(&OpenSSL_version)),require_root,&crypto_inode));
    identity.files.push_back(identify(provider,"libssl",library_path(reinterpret_cast<const void*>(&TLS_method)),require_root,&ssl_inode));
    return identity;
#else
    (void)provider; (void)require_root;
    throw CryptoError(ErrorCode::UnqualifiedEnvironment, "approved executable binding requires Linux, macOS, or Windows");
#endif
}
void verify_build_identity(const Provider& provider,const BuildIdentity& expected,bool require_root) {
    check(expected.files.size()==3,"build binding requires application, libcrypto and libssl");
    check(capture_build_identity(provider,require_root)==expected,"application or cryptographic library build mismatch");
}
}
