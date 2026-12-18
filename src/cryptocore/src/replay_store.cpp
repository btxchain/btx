// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/replay_store.hpp>
#if defined(_WIN32)
#include "win_trust.hpp"
#include <array>
namespace btx::cryptocore {
PersistentReplayStore::PersistentReplayStore(std::shared_ptr<Provider> provider,const std::string& path):provider_(std::move(provider)),directory_path_(path){
    if(!provider_)throw CryptoError(ErrorCode::InvalidArgument,"replay provider required");
    provider_->require_healthy();
    wintrust::walk(std::filesystem::path(path),false,true);
}
PersistentReplayStore::~PersistentReplayStore(){}
bool PersistentReplayStore::consume(const MessageBinding& binding,ByteView hash){
    provider_->require_healthy();
    if(hash.size()!=48)throw CryptoError(ErrorCode::InvalidArgument,"SHA-384 authenticated wire hash required");
    Bytes input;auto word=[&](const std::string& s){
        if(s.empty()||s.size()>256)throw CryptoError(ErrorCode::InvalidArgument,"invalid replay binding");
        const auto n=static_cast<std::uint32_t>(s.size());
        for(int shift=24;shift>=0;shift-=8)input.push_back(static_cast<std::uint8_t>(n>>shift));
        input.insert(input.end(),s.begin(),s.end());
    };
    if(binding.network.size()!=64||!binding.sequence)throw CryptoError(ErrorCode::InvalidArgument,"invalid replay binding");
    word("BTX/CryptoCore/Replay/v1");word(binding.network);word(binding.application);word(binding.sender);word(binding.recipient);word(binding.operation_id);
    input.insert(input.end(),{0,0,0,8});
    for(int shift=56;shift>=0;shift-=8)input.push_back(static_cast<std::uint8_t>(binding.sequence>>shift));
    const auto digest=provider_->hash(Digest::Sha384,input);
    static constexpr char digits[]="0123456789abcdef";
    std::string name;for(auto b:digest){name.push_back(digits[b>>4]);name.push_back(digits[b&15]);}name+=".replay";
    auto full=std::filesystem::path(directory_path_)/name;
    HANDLE raw=CreateFileW(full.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(raw==INVALID_HANDLE_VALUE){if(GetLastError()==ERROR_FILE_EXISTS)return false;throw CryptoError(ErrorCode::CryptoFailure,"replay persistence failed; do not retry the financial effect");}
    struct Close{HANDLE h;~Close(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}} guard{raw};
    std::array<std::uint8_t,8> magic{'B','T','X','R','P','L','Y','1'};
    Bytes record(magic.begin(),magic.end());record.insert(record.end(),hash.begin(),hash.end());
    DWORD wrote=0;if(!WriteFile(raw,record.data(),static_cast<DWORD>(record.size()),&wrote,nullptr)||wrote!=record.size()||!FlushFileBuffers(raw))
        throw CryptoError(ErrorCode::CryptoFailure,"replay persistence failed; do not retry the financial effect");
    // FlushFileBuffers returns ERROR_ACCESS_DENIED on a GENERIC_READ directory handle.
    // Flush a writable directory handle only, and never delete the replay record.
    const auto directory=std::filesystem::path(directory_path_);
    HANDLE dir=CreateFileW(directory.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    const bool writable_dir=dir!=INVALID_HANDLE_VALUE;
    if(!writable_dir)dir=CreateFileW(directory.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    if(dir==INVALID_HANDLE_VALUE)throw CryptoError(ErrorCode::CryptoFailure,"replay persistence failed; do not retry the financial effect");
    Close dir_guard{dir};
    if(writable_dir&&!FlushFileBuffers(dir))throw CryptoError(ErrorCode::CryptoFailure,"replay persistence failed; do not retry the financial effect");
    provider_->require_healthy();return true;
}
}
#else
#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace btx::cryptocore {
namespace {
[[noreturn]] void unsafe(){throw CryptoError(ErrorCode::UnsafePath,"unsafe replay-store directory");}
[[noreturn]] void io_error(){throw CryptoError(ErrorCode::CryptoFailure,"replay persistence failed; do not retry the financial effect");}
void check_directory(int fd,bool leaf){
    struct stat st{};
    if(fstat(fd,&st)!=0||!S_ISDIR(st.st_mode)||(st.st_mode&0022)||
       (st.st_uid!=0&&st.st_uid!=geteuid())||(leaf&&(st.st_mode&0077)))unsafe();
}
int directory(const std::string& path){
    if(path.empty()||path.front()!='/'||path.size()>4096||path.find('\0')!=std::string::npos||path.back()=='/')unsafe();
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)unsafe();
    try {
        check_directory(fd,false);std::size_t start=1;
        while(start<path.size()){
            auto end=path.find('/',start);if(end==std::string::npos)end=path.size();
            const auto part=path.substr(start,end-start);
            if(part.empty()||part=="."||part==".."||part.size()>255)unsafe();
            const int next=openat(fd,part.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
            if(next<0)unsafe();
            close(fd);fd=next;check_directory(fd,end==path.size());start=end+1;
        }
        return fd;
    }catch(...){close(fd);throw;}
}
void word(Bytes& data,const std::string& s){
    if(s.empty()||s.size()>256||!std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=33&&c<=126;}))
        throw CryptoError(ErrorCode::InvalidArgument,"invalid replay binding");
    const auto n=static_cast<std::uint32_t>(s.size());
    for(int shift=24;shift>=0;shift-=8)data.push_back(static_cast<std::uint8_t>(n>>shift));
    data.insert(data.end(),s.begin(),s.end());
}
std::string record_name(Provider& provider,const MessageBinding& binding){
    if(binding.network.size()!=64||!std::all_of(binding.network.begin(),binding.network.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');})||!binding.sequence)
        throw CryptoError(ErrorCode::InvalidArgument,"invalid replay binding");
    Bytes input;word(input,"BTX/CryptoCore/Replay/v1");word(input,binding.network);word(input,binding.application);
    word(input,binding.sender);word(input,binding.recipient);word(input,binding.operation_id);
    // Fixed-length sequence is preceded by its encoded length like other fields.
    input.insert(input.end(),{0,0,0,8});
    for(int shift=56;shift>=0;shift-=8)input.push_back(static_cast<std::uint8_t>(binding.sequence>>shift));
    const auto hash=provider.hash(Digest::Sha384,input);constexpr char digits[]="0123456789abcdef";
    std::string name;name.reserve(103);for(auto b:hash){name.push_back(digits[b>>4]);name.push_back(digits[b&15]);}name+=".replay";return name;
}
void sync_fd(int fd){while(fsync(fd)!=0){if(errno!=EINTR)io_error();}}
}
PersistentReplayStore::PersistentReplayStore(std::shared_ptr<Provider> provider,const std::string& path):provider_(std::move(provider)){
    if(!provider_)throw CryptoError(ErrorCode::InvalidArgument,"replay provider required");
    provider_->require_healthy();directory_fd_=directory(path);
}
PersistentReplayStore::~PersistentReplayStore(){if(directory_fd_>=0)close(directory_fd_);}
bool PersistentReplayStore::consume(const MessageBinding& binding,ByteView hash){
    provider_->require_healthy();if(hash.size()!=48)throw CryptoError(ErrorCode::InvalidArgument,"SHA-384 authenticated wire hash required");
    const auto name=record_name(*provider_,binding);
    int fd=openat(directory_fd_,name.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0){if(errno==EEXIST)return false;io_error();}
    // Never unlink after O_EXCL succeeds, including partial-write/fsync failures.
    // An existing empty or corrupt record is a deny tombstone, not a retry permit.
    try {
        const std::array<std::uint8_t,8> magic{'B','T','X','R','P','L','Y','1'};
        Bytes record(magic.begin(),magic.end());record.insert(record.end(),hash.begin(),hash.end());
        std::size_t offset=0;
        while(offset<record.size()){
            const auto n=write(fd,record.data()+offset,record.size()-offset);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)io_error();
            offset+=static_cast<std::size_t>(n);
        }
        sync_fd(fd);sync_fd(directory_fd_);
        const int closing=fd;fd=-1;if(close(closing)!=0)io_error();
        provider_->require_healthy();return true;
    }catch(...){if(fd>=0)close(fd);throw;}
}
}
#endif