// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/enrollment_state.hpp>
#if defined(_WIN32)
#include "win_trust.hpp"
namespace btx::cryptocore {
Bytes read_authority_file(const std::string& path,std::uint64_t uid,std::size_t limit){
    auto file=std::filesystem::path(path);
    wintrust::need(wintrust::owner_rid_is(file,uid),ErrorCode::UnsafePath,"authority owner does not match the configured identity");
    return wintrust::read_file(file,limit,uid==0);
}
EnrollmentCheckpoint::EnrollmentCheckpoint(std::string state,std::string authority,std::uint64_t uid,bool separate)
    : state_file_(std::move(state)),authority_file_(std::move(authority)),authority_uid_(uid){
    auto state_path=std::filesystem::path(state_file_);
    auto authority_path=std::filesystem::path(authority_file_);
    wintrust::need(state_path.lexically_normal()!=authority_path.lexically_normal(),ErrorCode::InvalidArgument,"checkpoint domains must differ");
    wintrust::walk(state_path.parent_path(),false,true);
    wintrust::walk(authority_path.parent_path(),uid==0,false);
    if(separate){
        const auto user=wintrust::current_sid();
        HANDLE handle=wintrust::open_existing(authority_path.parent_path().wstring());
        struct Close{HANDLE h;~Close(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}} guard{handle};
        PSID owner=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
        wintrust::need(GetSecurityInfo(handle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,&owner,nullptr,nullptr,nullptr,&sd)==ERROR_SUCCESS,ErrorCode::UnsafePath,"authority owner");
        struct Free{PSECURITY_DESCRIPTOR p;~Free(){if(p)LocalFree(p);}} hold{sd};
        wintrust::need(!EqualSid(owner,const_cast<unsigned char*>(user.data())),ErrorCode::UnsafePath,"approved enrollment authority must use a separate owner");
    }
}
void EnrollmentCheckpoint::accept(const std::string& organization,std::uint64_t epoch,ByteView hash){
    wintrust::need(hash.size()==48&&epoch>0&&!organization.empty(),ErrorCode::InvalidArgument,"checkpoint organization or digest");
    auto authority=read_authority_file(authority_file_,authority_uid_,1024);
    wintrust::need(!authority.empty(),ErrorCode::InvalidArgument,"authority checkpoint empty");
    auto path=std::filesystem::path(state_file_);
    auto lock_path=path;lock_path+=".lock";
    HANDLE lock=CreateFileW(lock_path.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    wintrust::need(lock!=INVALID_HANDLE_VALUE,ErrorCode::CryptoFailure,"checkpoint lock unavailable");
    struct Close{HANDLE h;~Close(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}} guard{lock};
    OVERLAPPED over{};wintrust::need(LockFileEx(lock,LOCKFILE_EXCLUSIVE_LOCK,0,1,0,&over),ErrorCode::CryptoFailure,"checkpoint locking failed");
    std::string text="BTXCE1\n"+organization+"\n"+std::to_string(epoch)+"\n";
    static constexpr char digits[]="0123456789abcdef";
    for(auto v:hash){text.push_back(digits[v>>4]);text.push_back(digits[v&15]);}
    text.push_back('\n');
    auto temp=path;temp+=".new";
    HANDLE out=CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    wintrust::need(out!=INVALID_HANDLE_VALUE,ErrorCode::CryptoFailure,"checkpoint temporary file unavailable");
    DWORD wrote=0;BOOL ok=WriteFile(out,text.data(),static_cast<DWORD>(text.size()),&wrote,nullptr);ok=ok&&wrote==text.size()&&FlushFileBuffers(out);CloseHandle(out);
    wintrust::need(ok&&MoveFileExW(temp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH),ErrorCode::CryptoFailure,"checkpoint durable replacement failed");
    UnlockFileEx(lock,0,1,0,&over);
}
}
#else
#include <algorithm>
#include <atomic>
#include <charconv>
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <limits>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace btx::cryptocore {
namespace {
[[noreturn]] void reject(const char* reason) { throw CryptoError(ErrorCode::InvalidArgument, reason); }
void need(bool ok, const char* reason) { if (!ok) reject(reason); }
struct File {
    int fd{-1}; explicit File(int value) : fd(value) {}
    ~File() { if (fd >= 0) close(fd); }
    File(const File&) = delete; File& operator=(const File&) = delete;
};
bool owner(uid_t uid, std::uint64_t expected) { return uid == 0 || uid == expected; }
int directory(const std::filesystem::path& path, std::uint64_t uid, bool private_leaf) {
    need(path.is_absolute() && path.lexically_normal() == path, "checkpoint path must be absolute and canonical");
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    need(fd >= 0, "checkpoint path root unavailable");
    try {
        for (const auto& part : path.relative_path()) {
            int next = openat(fd, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            need(next >= 0, "checkpoint directory unavailable"); close(fd); fd = next;
            struct stat st{};
            need(fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && owner(st.st_uid, uid) && !(st.st_mode & 0022),
                 "unsafe checkpoint directory owner or permissions");
        }
        struct stat st{};
        need(fstat(fd, &st) == 0 && (!private_leaf || (st.st_uid == uid && !(st.st_mode & 0077))),
             "checkpoint state directory must be service-private");
        return fd;
    } catch (...) { close(fd); throw; }
}
Bytes read_fd(int fd, std::uint64_t uid, std::size_t limit, bool private_file) {
    struct stat before{}, after{};
    need(fstat(fd, &before) == 0 && S_ISREG(before.st_mode) && before.st_nlink == 1 &&
         owner(before.st_uid, uid) && !(before.st_mode & 0022) &&
         (!private_file || (before.st_uid == uid && !(before.st_mode & 0077))) &&
         before.st_size >= 0 && static_cast<std::uint64_t>(before.st_size) <= limit,
         "unsafe checkpoint file owner, permissions, type, or size");
    Bytes result(static_cast<std::size_t>(before.st_size)); std::size_t off = 0;
    while (off < result.size()) {
        const auto n = read(fd, result.data() + off, result.size() - off);
        if (n < 0 && errno == EINTR) continue;
        need(n > 0, "truncated checkpoint file"); off += static_cast<std::size_t>(n);
    }
    unsigned char extra;
    need(read(fd, &extra, 1) == 0 && fstat(fd, &after) == 0 && before.st_size == after.st_size &&
         before.st_mtime == after.st_mtime && before.st_ctime == after.st_ctime,
         "checkpoint file changed during read");
    return result;
}
struct Record { std::string organization; std::uint64_t epoch; std::string hash; };
Record decode(ByteView bytes) {
    std::string_view input(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    std::string_view lines[4];
    for (auto& line : lines) { auto pos = input.find('\n'); need(pos != std::string_view::npos, "checkpoint framing"); line = input.substr(0,pos); input.remove_prefix(pos+1); }
    need(input.empty() && lines[0] == "BTXCE1" && !lines[1].empty() && lines[1].size() <= 256 &&
         std::all_of(lines[1].begin(),lines[1].end(),[](char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'||c==':'||c=='/'||c=='@';}),
         "checkpoint organization or version");
    std::uint64_t epoch{}; auto [end, ec] = std::from_chars(lines[2].data(), lines[2].data()+lines[2].size(), epoch);
    need(ec == std::errc{} && end == lines[2].data()+lines[2].size() && epoch > 0 &&
         std::to_string(epoch) == lines[2] && epoch <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()),
         "checkpoint epoch encoding");
    need(lines[3].size() == 96 && std::all_of(lines[3].begin(),lines[3].end(),[](char c){return (c>='a'&&c<='f')||(c>='0'&&c<='9');}),
         "checkpoint digest encoding");
    return {std::string(lines[1]),epoch,std::string(lines[3])};
}
std::string to_hex(ByteView value) { static constexpr char digits[]="0123456789abcdef"; std::string out; for(auto v:value){out+=digits[v>>4];out+=digits[v&15];} return out; }
std::string encode(const Record& record) { return "BTXCE1\n"+record.organization+"\n"+std::to_string(record.epoch)+"\n"+record.hash+"\n"; }
void save(int dir, const std::string& name, const std::string& content) {
    static std::atomic<unsigned long> counter{0};
    const auto temp = ".checkpoint."+std::to_string(getpid())+"."+std::to_string(counter++);
    File fd(openat(dir,temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));
    need(fd.fd>=0,"checkpoint temporary file unavailable");
    try {
        std::size_t pos=0;
        while(pos<content.size()){auto n=write(fd.fd,content.data()+pos,content.size()-pos);if(n<0&&errno==EINTR)continue;need(n>0,"checkpoint write failed");pos+=n;}
        need(fsync(fd.fd)==0,"checkpoint fsync failed");
        need(renameat(dir,temp.c_str(),dir,name.c_str())==0&&fsync(dir)==0,"checkpoint durable replacement failed");
    } catch (...) { unlinkat(dir,temp.c_str(),0); throw; }
}
}
Bytes read_authority_file(const std::string& path, std::uint64_t uid, std::size_t limit) {
    need(uid<=std::numeric_limits<uid_t>::max(),"authority UID out of range");
    const std::filesystem::path p(path); File dir(directory(p.parent_path(),uid,false));
    File file(openat(dir.fd,p.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));
    need(file.fd>=0,"authority checkpoint or snapshot unavailable"); return read_fd(file.fd,uid,limit,false);
}
EnrollmentCheckpoint::EnrollmentCheckpoint(std::string state, std::string authority, std::uint64_t uid, bool separate)
    : state_file_(std::move(state)), authority_file_(std::move(authority)), authority_uid_(uid) {
    need(!separate || uid!=geteuid(),"approved enrollment authority must use a separate UID");
    need(std::filesystem::path(state_file_).lexically_normal()!=std::filesystem::path(authority_file_).lexically_normal(),"checkpoint domains must differ");
}
void EnrollmentCheckpoint::accept(const std::string& organization,std::uint64_t epoch,ByteView hash) {
    need(hash.size()==48,"snapshot SHA-384 digest length");
    Record incoming{organization,epoch,to_hex(hash)};
    const auto text=encode(incoming); (void)decode(ByteView(reinterpret_cast<const std::uint8_t*>(text.data()),text.size()));
    const std::filesystem::path path(state_file_); File dir(directory(path.parent_path(),geteuid(),true));
    const auto lock_name=path.filename().string()+".lock";
    File lock(openat(dir.fd,lock_name.c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600));
    need(lock.fd>=0,"checkpoint lock unavailable"); struct stat st{};
    need(fstat(lock.fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_nlink==1&&st.st_uid==geteuid()&&!(st.st_mode&0077),"unsafe checkpoint lock");
    int rc; do{rc=flock(lock.fd,LOCK_EX);}while(rc<0&&errno==EINTR);need(rc==0,"checkpoint locking failed");
    // Consult the independently administered floor while holding the local lock.
    const auto guard=decode(read_authority_file(authority_file_,authority_uid_,1024));
    need(guard.organization==incoming.organization&&guard.epoch==incoming.epoch&&guard.hash==incoming.hash,
         "snapshot does not match current authority checkpoint");
    File previous(openat(dir.fd,path.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));
    if(previous.fd>=0){
        auto last=decode(read_fd(previous.fd,geteuid(),1024,true));
        need(last.organization==organization&&epoch>=last.epoch,"persistent enrollment epoch rollback");
        if(epoch==last.epoch){need(incoming.hash==last.hash,"persistent enrollment equivocation");return;}
    }else need(errno==ENOENT,"checkpoint state unavailable");
    save(dir.fd,path.filename(),text);
}
}
#endif