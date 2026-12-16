#pragma once
// Copyright (c) 2026 The BTX developers. MIT license.
// Local, bounded, one-request CryptoCore bridge. No listening socket or network RPC.
#include <btx/cryptocore/provider.hpp>
#include <btx/cryptocore/build_identity.hpp>
#include "hsm_bridge.hpp"
#include <univalue.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace btx::cryptocore;
namespace {
constexpr std::size_t MAX_JSON=32*1024*1024;
[[noreturn]]void bad(const char* message){throw CryptoError(ErrorCode::InvalidArgument,message);}
void require(bool b,const char* m){if(!b)bad(m);}
void shape(const UniValue& v,std::initializer_list<const char*> fields){
    require(v.isObject(),"object required");std::set<std::string> a,b;
    for(auto* f:fields)a.insert(f);for(const auto& f:v.getKeys())require(b.insert(f).second,"duplicate key");require(a==b,"unexpected/missing field");
}
void safe_json(const UniValue& v,unsigned int depth=0){
    require(depth<32,"JSON nesting limit");
    if(v.isObject()){std::set<std::string> keys;for(const auto& k:v.getKeys()){require(keys.insert(k).second,"duplicate JSON key");safe_json(v[k],depth+1);}}
    else if(v.isArray()){require(v.size()<100000,"JSON array limit");for(const auto& e:v.getValues())safe_json(e,depth+1);}
    else if(v.isNum()){auto s=v.getValStr();require(!s.empty()&&s!="-0"&&s.find_first_not_of("-0123456789")==std::string::npos,"integer JSON required");(void)v.getInt<std::int64_t>();}
}
UniValue parse(const std::string& data){require(data.size()<=MAX_JSON,"JSON limit");UniValue v;require(v.read(data),"invalid JSON");safe_json(v);return v;}
std::string str(const UniValue& v,const char* key){require(v.exists(key)&&v[key].isStr(),"string required");return v[key].get_str();}
std::uint64_t num(const UniValue& v,const char* key){require(v.exists(key)&&v[key].isNum(),"integer required");auto x=v[key].getInt<std::int64_t>();require(x>=0,"nonnegative integer required");return static_cast<std::uint64_t>(x);}
std::string b64(ByteView b){if(b.empty())return {};require(b.size()<=MAX_JSON/2,"base64 limit");std::string s(4*((b.size()+2)/3),'\0');EVP_EncodeBlock(reinterpret_cast<unsigned char*>(s.data()),b.data(),b.size());return s;}
Bytes unb64(const std::string& s,std::size_t cap=16*1024*1024){
    require(s.size()%4==0&&s.size()<=(cap+2)/3*4,"base64 bounds");if(s.empty())return {};
    auto equal=s.find('=');if(equal!=std::string::npos)require(equal>=s.size()-2&&s.find_first_not_of('=',equal)==std::string::npos,"base64 padding");
    for(std::size_t i=0;i<(equal==std::string::npos?s.size():equal);++i)require((s[i]>='A'&&s[i]<='Z')||(s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='+'||s[i]=='/',"base64 alphabet");
    Bytes out(s.size()/4*3);int n=EVP_DecodeBlock(out.data(),reinterpret_cast<const unsigned char*>(s.data()),s.size());require(n>=0,"base64 decode");if(s.back()=='=')--n;if(s.size()>1&&s[s.size()-2]=='=')--n;out.resize(n);require(out.size()<=cap&&b64(out)==s,"noncanonical base64");return out;
}
Bytes field(const UniValue& v,const char* name,std::size_t cap=16*1024*1024){return unb64(str(v,name),cap);}
std::string hex(ByteView b){static constexpr char H[]="0123456789abcdef";std::string s;for(auto v:b){s+=H[v>>4];s+=H[v&15];}return s;}
std::string canonical(const UniValue& v){
    if(v.isObject()){UniValue o(UniValue::VOBJ);auto keys=v.getKeys();std::sort(keys.begin(),keys.end());for(const auto& k:keys)o.pushKV(k,parse(canonical(v[k])));return o.write();}
    if(v.isArray()){UniValue a(UniValue::VARR);for(const auto& e:v.getValues())a.push_back(parse(canonical(e)));return a.write();}return v.write();
}
#if defined(_WIN32)
struct Fd{HANDLE n{INVALID_HANDLE_VALUE};explicit Fd(HANDLE v):n(v){}~Fd(){if(n!=INVALID_HANDLE_VALUE)CloseHandle(n);}Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;};
[[maybe_unused]] inline void ensure_winsock(){
    static const bool started=[]{WSADATA data{};return WSAStartup(MAKEWORD(2,2),&data)==0;}();
    require(started,"winsock");
}
[[maybe_unused]] inline int unsetenv(const char* name){return name&&*name&&SetEnvironmentVariableA(name,nullptr)?0:-1;}
std::filesystem::path utf8_path(const std::string& bytes){
    require(bytes.find('\0')==std::string::npos,"absolute canonical path required");
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(bytes.data()),bytes.size()));
}
std::wstring directory_path(HANDLE dir){
    DWORD n=GetFinalPathNameByHandleW(dir,nullptr,0,FILE_NAME_NORMALIZED);require(n>1,"directory path");
    std::wstring path(n,L'\0');DWORD got=GetFinalPathNameByHandleW(dir,path.data(),n,FILE_NAME_NORMALIZED);require(got>1&&got<=n,"directory path");
    path.resize(path[got-1]==L'\0'?got-1:got);
    require(path.rfind(L"\\\\?\\UNC\\",0)!=0&&path.rfind(L"\\\\.\\UNC\\",0)!=0,"local path required");return path;
}
std::string utf8_name(const std::filesystem::path& path){auto u8=path.filename().u8string();return std::string(reinterpret_cast<const char*>(u8.data()),u8.size());}
std::wstring widen_component(const std::string& name){
    require(!name.empty()&&name!="."&&name!=".."&&name.find_first_of("/\\")==std::string::npos,"unsafe path component");
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,name.data(),static_cast<int>(name.size()),nullptr,0);require(n>0,"path encoding");
    std::wstring out(static_cast<std::size_t>(n),L'\0');require(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,name.data(),static_cast<int>(name.size()),out.data(),n)==n,"path encoding");return out;
}
std::wstring joined(HANDLE dir,const std::string& name){auto path=directory_path(dir);if(path.empty()||path.back()!=L'\\')path.push_back(L'\\');path+=widen_component(name);return path;}
bool same_identity(const BY_HANDLE_FILE_INFORMATION& a,const BY_HANDLE_FILE_INFORMATION& b){
    return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow&&
           a.nFileSizeHigh==b.nFileSizeHigh&&a.nFileSizeLow==b.nFileSizeLow&&a.nNumberOfLinks==b.nNumberOfLinks&&
           a.ftLastWriteTime.dwLowDateTime==b.ftLastWriteTime.dwLowDateTime&&a.ftLastWriteTime.dwHighDateTime==b.ftLastWriteTime.dwHighDateTime;
}
std::vector<unsigned char> current_user_sid(){
    HANDLE token=nullptr;require(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token),"user token");
    struct Close{HANDLE h;~Close(){if(h)CloseHandle(h);}} guard{token};DWORD need=0;GetTokenInformation(token,TokenUser,nullptr,0,&need);require(need>0,"user token");
    std::vector<unsigned char> buf(need);require(GetTokenInformation(token,TokenUser,buf.data(),need,&need),"user token");
    auto* user=reinterpret_cast<TOKEN_USER*>(buf.data());DWORD len=GetLengthSid(user->User.Sid);std::vector<unsigned char> sid(len);require(CopySid(len,sid.data(),user->User.Sid),"user sid");return sid;
}
bool outsider_allow(PACL dacl,bool any_access){
    if(!dacl)return true;ACL_SIZE_INFORMATION size{};if(!GetAclInformation(dacl,&size,sizeof(size),AclSizeInformation))return true;
    std::array<std::array<unsigned char,SECURITY_MAX_SID_SIZE>,3> storage{};std::array<PSID,3> outsiders{};
    const WELL_KNOWN_SID_TYPE kinds[]={WinWorldSid,WinAuthenticatedUserSid,WinBuiltinUsersSid};
    for(int i=0;i<3;++i){DWORD len=SECURITY_MAX_SID_SIZE;if(!CreateWellKnownSid(kinds[i],nullptr,storage[static_cast<std::size_t>(i)].data(),&len))return true;outsiders[static_cast<std::size_t>(i)]=storage[static_cast<std::size_t>(i)].data();}
    constexpr DWORD write_bits=FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_ATTRIBUTES|FILE_WRITE_EA|GENERIC_WRITE|GENERIC_ALL|DELETE|WRITE_DAC|WRITE_OWNER;
    constexpr DWORD any_bits=write_bits|FILE_READ_DATA|FILE_READ_ATTRIBUTES|FILE_READ_EA|GENERIC_READ|GENERIC_EXECUTE|READ_CONTROL;
    const DWORD interesting=any_access?any_bits:write_bits;
    for(DWORD i=0;i<size.AceCount;++i){LPVOID ace=nullptr;if(!GetAce(dacl,i,&ace)||!ace)return true;auto type=static_cast<ACE_HEADER*>(ace)->AceType;if(type==ACCESS_ALLOWED_OBJECT_ACE_TYPE)return true;if(type!=ACCESS_ALLOWED_ACE_TYPE)continue;
        auto* allow=static_cast<ACCESS_ALLOWED_ACE*>(ace);for(PSID sid:outsiders)if(EqualSid(sid,reinterpret_cast<PSID>(&allow->SidStart))&&(allow->Mask&interesting))return true;}
    return false;
}
bool owner_ok(PSID owner,const std::vector<unsigned char>& user,bool private_file){
    if(!owner||!IsValidSid(owner))return false;if(EqualSid(owner,const_cast<unsigned char*>(user.data())))return true;if(private_file)return false;
    std::array<unsigned char,SECURITY_MAX_SID_SIZE> system{},admins{};DWORD ls=SECURITY_MAX_SID_SIZE,la=SECURITY_MAX_SID_SIZE;
    if(!CreateWellKnownSid(WinLocalSystemSid,nullptr,system.data(),&ls)||!CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admins.data(),&la))return false;
    return EqualSid(owner,system.data())||EqualSid(owner,admins.data());
}
void require_admin(HANDLE file){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    require(GetSecurityInfo(file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS,"file security unavailable");
    struct Free{PSECURITY_DESCRIPTOR p;~Free(){if(p)LocalFree(p);}} guard{sd};
    std::array<unsigned char,SECURITY_MAX_SID_SIZE> system{},admins{};DWORD ls=SECURITY_MAX_SID_SIZE,la=SECURITY_MAX_SID_SIZE;
    require(CreateWellKnownSid(WinLocalSystemSid,nullptr,system.data(),&ls)&&CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,admins.data(),&la),"admin sid");
    require(owner&&(EqualSid(owner,system.data())||EqualSid(owner,admins.data()))&&!outsider_allow(dacl,false),"approved file must be administrator-owned");
}
void require_trusted(HANDLE file,bool private_file){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    require(GetSecurityInfo(file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS,"file security unavailable");
    struct Free{PSECURITY_DESCRIPTOR p;~Free(){if(p)LocalFree(p);}} guard{sd};
    require(owner_ok(owner,current_user_sid(),private_file)&&!outsider_allow(dacl,private_file),"untrusted file owner/permissions");
}
void require_directory(HANDLE dir,bool private_file){
    BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(dir,&info),"directory path");
    require((info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)==0,"directory path");
    require_trusted(dir,private_file);
}
HANDLE open_directory(const std::wstring& path,bool durable){
    DWORD access=durable?(GENERIC_READ|GENERIC_WRITE):FILE_GENERIC_READ;
    HANDLE dir=CreateFileW(path.c_str(),access,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    require(dir!=INVALID_HANDLE_VALUE,"directory path");return dir;
}
HANDLE directory(const std::filesystem::path& p,bool root_only,bool durable){
    (void)root_only;
    require(p.is_absolute()&&p.lexically_normal()==p,"absolute canonical path required");
    auto wide=p.wstring();require(!(wide.size()>=2&&wide[0]==L'\\'&&wide[1]==L'\\'),"local path required");
    HANDLE current=open_directory(p.root_path().wstring(),durable);
    try{require_directory(current,false);std::wstring walked=directory_path(current);for(const auto& piece:p.relative_path()){
        auto part=piece.wstring();require(!part.empty()&&part!=L"."&&part!=L".."&&part.find(L'\\')==std::wstring::npos&&part.find(L'/')==std::wstring::npos,"directory path");
        if(walked.empty()||walked.back()!=L'\\')walked.push_back(L'\\');walked+=part;HANDLE next=open_directory(walked,durable);CloseHandle(current);current=next;require_directory(current,false);
    }if(root_only)require_admin(current);return current;}catch(...){CloseHandle(current);throw;}
}
bool absent_leaf(HANDLE dir,const std::string& name,const char* other_error){
    auto path=joined(dir,name);DWORD attr=GetFileAttributesW(path.c_str());if(attr==INVALID_FILE_ATTRIBUTES){DWORD err=GetLastError();require(err==ERROR_FILE_NOT_FOUND||err==ERROR_PATH_NOT_FOUND,other_error);return true;}
    require((attr&FILE_ATTRIBUTE_REPARSE_POINT)==0,other_error);return false;
}
[[maybe_unused]] inline int fsync(HANDLE file){return file!=INVALID_HANDLE_VALUE&&FlushFileBuffers(file)?0:-1;}
[[maybe_unused]] inline int mkdirat(HANDLE dir,const char* name,int){
    try{
        if(dir==INVALID_HANDLE_VALUE||!name)return -1;auto leaf=widen_component(name);auto path=directory_path(dir);if(path.empty()||path.back()!=L'\\')path.push_back(L'\\');path+=leaf;
        if(GetFileAttributesW(path.c_str())!=INVALID_FILE_ATTRIBUTES)return -1;auto user=current_user_sid();EXPLICIT_ACCESS_W entry{};
        entry.grfAccessPermissions=GENERIC_ALL;entry.grfAccessMode=SET_ACCESS;entry.grfInheritance=NO_INHERITANCE;entry.Trustee.TrusteeForm=TRUSTEE_IS_SID;entry.Trustee.TrusteeType=TRUSTEE_IS_USER;entry.Trustee.ptstrName=reinterpret_cast<LPWSTR>(user.data());
        PACL acl=nullptr;if(SetEntriesInAclW(1,&entry,nullptr,&acl)!=ERROR_SUCCESS||!acl)return -1;struct Acl{PACL p;~Acl(){if(p)LocalFree(p);}} hold{acl};
        SECURITY_DESCRIPTOR descriptor{};if(!InitializeSecurityDescriptor(&descriptor,SECURITY_DESCRIPTOR_REVISION)||!SetSecurityDescriptorDacl(&descriptor,TRUE,acl,FALSE))return -1;
        SECURITY_ATTRIBUTES attributes{sizeof(attributes),&descriptor,FALSE};return CreateDirectoryW(path.c_str(),&attributes)?0:-1;
    }catch(...){return -1;}
}
Bytes readfile(const std::string& name,std::size_t cap,bool private_file=false,bool root_only=false){
    auto p=utf8_path(name);require(p.is_absolute()&&p.lexically_normal()==p&&p.has_filename(),"absolute canonical path required");
    Fd dir(directory(p.parent_path(),false,false));auto full=joined(dir.n,utf8_name(p));
    HANDLE raw=CreateFileW(full.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);require(raw!=INVALID_HANDLE_VALUE,"trusted file unavailable");Fd fd(raw);
    BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(fd.n,&info),"trusted file mode/size");
    require((info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)==0&&(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==0&&info.nNumberOfLinks==1,"trusted file mode/size");
    if(root_only)require_admin(fd.n);else require_trusted(fd.n,private_file);ULONGLONG size=(static_cast<ULONGLONG>(info.nFileSizeHigh)<<32)|info.nFileSizeLow;require(size<=cap,"trusted file mode/size");
    Bytes data(static_cast<std::size_t>(size));std::size_t pos=0;while(pos<data.size()){DWORD got=0;DWORD chunk=static_cast<DWORD>(std::min<std::size_t>(data.size()-pos,1u<<20));require(ReadFile(fd.n,data.data()+pos,chunk,&got,nullptr)&&got>0,"file truncated");pos+=got;}
    DWORD extra_n=0;unsigned char extra=0;require(ReadFile(fd.n,&extra,1,&extra_n,nullptr)&&extra_n==0,"file changed");BY_HANDLE_FILE_INFORMATION after{};require(GetFileInformationByHandle(fd.n,&after)&&same_identity(info,after),"file changed");return data;
}
void createfile(const std::string& dirpath,const std::string& name,ByteView data){
    Fd dir(directory(utf8_path(dirpath),false,true));auto full=joined(dir.n,name);auto user=current_user_sid();EXPLICIT_ACCESS_W entry{};
    entry.grfAccessPermissions=GENERIC_ALL;entry.grfAccessMode=SET_ACCESS;entry.grfInheritance=NO_INHERITANCE;entry.Trustee.TrusteeForm=TRUSTEE_IS_SID;entry.Trustee.TrusteeType=TRUSTEE_IS_USER;entry.Trustee.ptstrName=reinterpret_cast<LPWSTR>(user.data());
    PACL acl=nullptr;require(SetEntriesInAclW(1,&entry,nullptr,&acl)==ERROR_SUCCESS&&acl,"private key DACL");struct Acl{PACL p;~Acl(){if(p)LocalFree(p);}} hold{acl};
    SECURITY_DESCRIPTOR descriptor{};require(InitializeSecurityDescriptor(&descriptor,SECURITY_DESCRIPTOR_REVISION)&&SetSecurityDescriptorDacl(&descriptor,TRUE,acl,FALSE),"private key DACL");
    SECURITY_ATTRIBUTES attributes{sizeof(attributes),&descriptor,FALSE};
    HANDLE raw=CreateFileW(full.c_str(),GENERIC_WRITE,0,&attributes,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);require(raw!=INVALID_HANDLE_VALUE,"key already exists or unsafe key path");Fd file(raw);
    try{BY_HANDLE_FILE_INFORMATION info{};require(GetFileInformationByHandle(file.n,&info)&&(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)==0&&info.nNumberOfLinks==1,"key already exists or unsafe key path");
        std::size_t pos=0;while(pos<data.size()){DWORD wrote=0;DWORD chunk=static_cast<DWORD>(std::min<std::size_t>(data.size()-pos,1u<<20));require(WriteFile(file.n,data.data()+pos,chunk,&wrote,nullptr)&&wrote>0,"key write");pos+=wrote;}
        require(FlushFileBuffers(file.n)&&FlushFileBuffers(dir.n),"key durability");
    }catch(...){CloseHandle(file.n);file.n=INVALID_HANDLE_VALUE;DeleteFileW(full.c_str());FlushFileBuffers(dir.n);throw;}
}
#else
struct Fd{int n{-1};explicit Fd(int v):n(v){}~Fd(){if(n>=0)close(n);}Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;};
inline const struct timespec& mtime_of(const struct stat& st){
#if defined(__APPLE__)
    return st.st_mtimespec;
#else
    return st.st_mtim;
#endif
}
inline const struct timespec& ctime_of(const struct stat& st){
#if defined(__APPLE__)
    return st.st_ctimespec;
#else
    return st.st_ctim;
#endif
}
int directory(const std::filesystem::path& p,bool root_only){
    require(p.is_absolute()&&p.lexically_normal()==p,"absolute canonical path required");
    int current=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);require(current>=0,"path root");
    try{for(const auto& piece:p.relative_path()){
        int next=openat(current,piece.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);require(next>=0,"directory path");close(current);current=next;struct stat st{};
        require(fstat(current,&st)==0&&S_ISDIR(st.st_mode)&&!(st.st_mode&0022)&&(st.st_uid==0||(!root_only&&st.st_uid==geteuid())),"untrusted directory owner/permissions");
    }return current;}catch(...){close(current);throw;}
}
Bytes readfile(const std::string& name,std::size_t cap,bool private_file=false,bool root_only=false){
    std::filesystem::path p(name);Fd dir(directory(p.parent_path(),root_only));Fd fd(openat(dir.n,p.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));require(fd.n>=0,"trusted file unavailable");struct stat st{};
    require(fstat(fd.n,&st)==0&&S_ISREG(st.st_mode)&&st.st_nlink==1&&st.st_size>=0&&static_cast<std::uint64_t>(st.st_size)<=cap&&!(st.st_mode&0022)&&(!private_file||!(st.st_mode&0077))&&(st.st_uid==0||(!root_only&&st.st_uid==geteuid())),"trusted file mode/size");
    Bytes data(st.st_size);std::size_t pos=0;while(pos<data.size()){ssize_t n=read(fd.n,data.data()+pos,data.size()-pos);if(n<0&&errno==EINTR)continue;require(n>0,"file truncated");pos+=n;}unsigned char extra;require(read(fd.n,&extra,1)==0,"file changed");return data;
}
void createfile(const std::string& dirpath,const std::string& name,ByteView data){
    Fd dir(directory(dirpath,false));Fd fd(openat(dir.n,name.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));require(fd.n>=0,"key already exists or unsafe key path");
    try{std::size_t pos=0;while(pos<data.size()){ssize_t n=write(fd.n,data.data()+pos,data.size()-pos);if(n<0&&errno==EINTR)continue;require(n>0,"key write");pos+=n;}require(fsync(fd.n)==0&&fsync(dir.n)==0,"key durability");}catch(...){unlinkat(dir.n,name.c_str(),0);fsync(dir.n);throw;}
}
#endif
void ref(const std::string& r){require(!r.empty()&&r.size()<=96&&std::all_of(r.begin(),r.end(),[](char c){return(c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_';}),"invalid key reference");}
Secret secret_file(const std::string& p){auto data=readfile(p,32,true);require(data.size()==32,"KEK must contain 32 raw bytes");Secret key(data);OPENSSL_cleanse(data.data(),data.size());return key;}
Config config(const UniValue& m){
    require(num(m,"version")==1,"manifest version");Config c;
    const auto mode=str(m,"mode");if(mode=="PUBLIC_TEST"){c=Config::public_test();return c;}require(mode=="APPROVED","unknown provider mode");
    c.integrity_config_file=str(m,"integrity_config_file");c.module_file=str(m,"module_file");c.expected_module_sha256=str(m,"module_sha256");c.expected_config_sha256=str(m,"config_sha256");
    c.expected_provider_version=str(m,"provider_version");c.expected_operating_environment=str(m,"operating_environment");c.deployment_qualification_id=str(m,"qualification_id");return c;
}
struct Vault {
    Provider& p;const UniValue& manifest;
    void active(const std::string& keyref){
        ref(keyref);
#if defined(_WIN32)
        Fd dir(directory(utf8_path(str(manifest,"key_directory")),false,false));
        require(absent_leaf(dir.n,keyref+".retired","retired key reference"),"retired key reference");
#else
        Fd dir(directory(str(manifest,"key_directory"),false));struct stat st{};
        require(fstatat(dir.n,(keyref+".retired").c_str(),&st,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT,"retired key reference");
#endif
    }
    UniValue load(const std::string& keyref){active(keyref);auto raw=readfile(str(manifest,"key_directory")+"/"+keyref+".key",65536,true);auto doc=parse({raw.begin(),raw.end()});shape(doc,{"metadata","nonce_b64","ciphertext_b64","tag_b64"});return doc;}
    Key get(const std::string& keyref,const std::string& algorithm,ByteView context){
        auto doc=load(keyref);const auto& meta=doc["metadata"];
        require(str(meta,"key_ref")==keyref&&str(meta,"algorithm")==algorithm&&num(meta,"version")==1,"vault key metadata mismatch");
        require(meta["allowed_contexts_b64"].isArray(),"key context policy required");bool allowed=false;for(const auto& c:meta["allowed_contexts_b64"].getValues())if(c.isStr()&&c.get_str()==b64(context))allowed=true;require(allowed,"key context is not authorized");
        auto master=secret_file(str(manifest,"vault_kek_file"));AeadBox box;auto nonce=field(doc,"nonce_b64",12),tag=field(doc,"tag_b64",16);require(nonce.size()==12&&tag.size()==16,"vault AEAD shape");std::copy(nonce.begin(),nonce.end(),box.nonce.begin());std::copy(tag.begin(),tag.end(),box.tag.begin());box.ciphertext=field(doc,"ciphertext_b64",32768);
        auto raw=p.open(master,box,bytes_of(canonical(meta)));
        const bool approved=str(meta,"generation_mode")=="APPROVED"&&str(meta,"generation_provider")=="3.5.9";
        require(p.mode()!=Mode::Approved||approved,"public/unqualified key cannot enter approved signer");
        return p.import_private_der(algorithm_from_name(algorithm),raw,approved?KeyOrigin::ImportedApproved:KeyOrigin::ImportedUnqualified);
    }
    UniValue save(const UniValue& a, Key& key,const std::string& generation_mode,const std::string& origin_ref){
        auto keyref=str(a,"key_ref"),algo=str(a,"algorithm"),purpose=str(a,"purpose");active(keyref);
        static const std::set<std::string> purposes{"TREASURY_BCP1","IDENTITY","RECEIPT","RELEASE","AUTHORIZATION","TRANSPORT","ENCRYPTION"};require(purposes.count(purpose),"unknown key purpose");
        require(a["allowed_contexts_b64"].isArray()&&a["allowed_contexts_b64"].size()>0&&a["allowed_contexts_b64"].size()<=16,"key contexts required");
        std::set<std::string> contexts;
        for(const auto& v:a["allowed_contexts_b64"].getValues())require(v.isStr()&&unb64(v.get_str(),255).size()<=255&&contexts.insert(v.get_str()).second,"key context bounds/duplicate");
        auto der=p.export_private_der(key);UniValue meta(UniValue::VOBJ);
        meta.pushKV("version",1);meta.pushKV("key_ref",keyref);meta.pushKV("algorithm",algo);meta.pushKV("purpose",purpose);meta.pushKV("allowed_contexts_b64",a["allowed_contexts_b64"]);
        meta.pushKV("generation_mode",generation_mode);meta.pushKV("generation_provider",p.evidence().provider_version);meta.pushKV("qualification_id",p.evidence().deployment_qualification_id);meta.pushKV("origin_ref",origin_ref);
        auto master=secret_file(str(manifest,"vault_kek_file"));auto box=p.seal(master,der,bytes_of(canonical(meta)));UniValue doc(UniValue::VOBJ);
        doc.pushKV("metadata",meta);doc.pushKV("nonce_b64",b64(box.nonce));doc.pushKV("ciphertext_b64",b64(box.ciphertext));doc.pushKV("tag_b64",b64(box.tag));auto encoded=canonical(doc);createfile(str(manifest,"key_directory"),keyref+".key",bytes_of(encoded));
        UniValue result(UniValue::VOBJ);result.pushKV("key_ref",keyref);result.pushKV("public_key_b64",b64(p.export_public_der(key)));result.pushKV("public_key_raw_b64",b64(p.export_public_raw(key)));result.pushKV("metadata",meta);return result;
    }
    UniValue generate(const UniValue& a){
        shape(a,{"key_ref","algorithm","purpose","allowed_contexts_b64"});auto key=p.generate_key(algorithm_from_name(str(a,"algorithm")));
        return save(a,key,p.mode()==Mode::Approved?"APPROVED":"PUBLIC_TEST","PROVIDER_GENERATED");
    }
    UniValue import_key(const UniValue& a){
        shape(a,{"key_ref","algorithm","purpose","allowed_contexts_b64","private_key_b64","encoding","origin_ref"});
        auto raw=field(a,"private_key_b64",32768);Secret material(raw);OPENSSL_cleanse(raw.data(),raw.size());auto alg=algorithm_from_name(str(a,"algorithm"));auto encoding=str(a,"encoding");require(encoding=="DER"||encoding=="NATIVE_RAW","key import encoding");
        auto key=encoding=="DER"?p.import_private_der(alg,material,KeyOrigin::ImportedUnqualified):p.import_private_raw(alg,material,KeyOrigin::ImportedUnqualified);
        auto der=p.export_private_der(key);auto fingerprint=hex(p.hash(Digest::Sha384,der));auto origin=str(a,"origin_ref");require(!origin.empty()&&origin.size()<=512,"import origin reference bounds");bool approved=false;
        if(manifest.exists("approved_imports")&&manifest["approved_imports"].isObject()&&manifest["approved_imports"].exists(fingerprint)){
            const auto& record=manifest["approved_imports"][fingerprint];shape(record,{"algorithm","purpose","origin_ref","source_generation_qualified"});
            approved=str(record,"algorithm")==str(a,"algorithm")&&str(record,"purpose")==str(a,"purpose")&&str(record,"origin_ref")==origin&&record["source_generation_qualified"].isBool()&&record["source_generation_qualified"].get_bool();
        }
        // Imported provenance is preserved. The approved signer still refuses an
        // unqualified key even though its encrypted storage can be approved.
        return save(a,key,approved&&p.mode()==Mode::Approved?"APPROVED":"IMPORTED_UNQUALIFIED",origin);
    }
    UniValue destroy(const UniValue& a){
        shape(a,{"key_ref","reason"});auto keyref=str(a,"key_ref");ref(keyref);auto reason=str(a,"reason");require(!reason.empty()&&reason.size()<=256,"retirement reason");
#if defined(_WIN32)
        Fd dir(directory(utf8_path(str(manifest,"key_directory")),false,true));
        if(absent_leaf(dir.n,keyref+".retired","retirement check")){
            (void)load(keyref);UniValue tombstone(UniValue::VOBJ);tombstone.pushKV("version",1);tombstone.pushKV("key_ref",keyref);tombstone.pushKV("reason",reason);auto encoded=tombstone.write();createfile(str(manifest,"key_directory"),keyref+".retired",bytes_of(encoded));
        }
        auto key_path=joined(dir.n,keyref+".key");if(!DeleteFileW(key_path.c_str()))require(GetLastError()==ERROR_FILE_NOT_FOUND,"retired key cleanup");require(FlushFileBuffers(dir.n),"retirement durability");
#else
        Fd dir(directory(str(manifest,"key_directory"),false));struct stat st{};
        if(fstatat(dir.n,(keyref+".retired").c_str(),&st,AT_SYMLINK_NOFOLLOW)!=0){
            require(errno==ENOENT,"retirement check");(void)load(keyref);UniValue tombstone(UniValue::VOBJ);tombstone.pushKV("version",1);tombstone.pushKV("key_ref",keyref);tombstone.pushKV("reason",reason);auto encoded=tombstone.write();createfile(str(manifest,"key_directory"),keyref+".retired",bytes_of(encoded));
        }
        require(unlinkat(dir.n,(keyref+".key").c_str(),0)==0||errno==ENOENT,"retired key cleanup");require(fsync(dir.n)==0,"retirement durability");
#endif
        UniValue result(UniValue::VOBJ);result.pushKV("key_ref",keyref);result.pushKV("retired",true);result.pushKV("backup_erasure_claimed",false);return result;
    }
};
BuildIdentity build_binding(const UniValue& value){
    shape(value,{"library_version","files"});BuildIdentity result;result.library_version=str(value,"library_version");
    require(value["files"].isArray()&&value["files"].size()==3,"exact executable/library binding required");
    for(const auto& file:value["files"].getValues()){
        shape(file,{"role","path","sha384"});auto digest=str(file,"sha384");
        require(digest.size()==96&&digest.find_first_not_of("0123456789abcdef")==std::string::npos,"build hash encoding");
        result.files.push_back({str(file,"role"),str(file,"path"),digest});
    }return result;
}
UniValue build_binding_json(const BuildIdentity& identity){
    UniValue out(UniValue::VOBJ),files(UniValue::VARR);out.pushKV("library_version",identity.library_version);
    for(const auto& file:identity.files){UniValue row(UniValue::VOBJ);row.pushKV("role",file.role);row.pushKV("path",file.path);row.pushKV("sha384",file.sha384);files.push_back(row);}out.pushKV("files",files);return out;
}
std::string provider_policy_digest(const Provider& provider,const UniValue& manifest){
    require(manifest.isObject()&&num(manifest,"version")==1&&str(manifest,"mode")=="APPROVED"&&
            manifest["deployment_qualified"].isBool()&&manifest["deployment_qualified"].get_bool(),
            "qualified candidate provider policy required");
    const auto claim_path=str(manifest,"qualification_claim_file"),claim_hash=str(manifest,"qualification_claim_sha384");
    require(!claim_path.empty()&&claim_path[0]=='/'&&claim_hash.size()==96&&
            claim_hash.find_first_not_of("0123456789abcdef")==std::string::npos,"qualification policy fields required");
    UniValue projected(UniValue::VOBJ);
    for(const auto& key:manifest.getKeys())if(key!="qualification_claim_sha384")projected.pushKV(key,manifest[key]);
    static constexpr char domain[]="BTXCC-PROVIDER-POLICY-1";
    std::string encoded(domain,sizeof(domain)); // Include exactly one domain-separating NUL.
    encoded+=canonical(projected);
    return hex(provider.hash(Digest::Sha384,bytes_of(encoded)));
}
UniValue evidence(const Provider& p,const UniValue& m){
    const auto& e=p.evidence();UniValue v(UniValue::VOBJ);const bool approved=p.mode()==Mode::Approved&&p.healthy();
    v.pushKV("approved",approved);v.pushKV("profile_id",approved?"BTX-APPROVED-1":"PUBLIC_TEST");v.pushKV("provider_name",approved?"OpenSSL FIPS Provider":e.provider_name);
    v.pushKV("provider_version",e.provider_version);v.pushKV("library_version",e.library_version);v.pushKV("certificate",approved?"5586":"");v.pushKV("self_test_passed",e.initialization_self_tests_passed);
    // A boolean and an arbitrary identifier cannot qualify a deployment. The
    // root-owned manifest pins a separately provisioned, root-owned record.
    bool qualified=false;
    if(m.exists("deployment_qualified"))require(m["deployment_qualified"].isBool(),"qualification flag type");
    if(approved&&m.exists("deployment_qualified")&&m["deployment_qualified"].get_bool()) {
        auto raw=readfile(str(m,"qualification_claim_file"),65536,false,true);
        require(hex(p.hash(Digest::Sha384,raw))==str(m,"qualification_claim_sha384"),"qualification record integrity");
        auto claim=parse({raw.begin(),raw.end()});
        shape(claim,{"version","qualification_id","product","profile_id","certificate","provider_version","module_sha256","config_sha256","operating_environment","not_before_utc","expires_utc","status","scope","build_binding","release_manifest_sha384","release_counter","release_acceptance_file","release_acceptance_sha384","services"});
        auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        const auto first=num(claim,"not_before_utc"),last=num(claim,"expires_utc");
        require(num(claim,"version")==2&&str(claim,"qualification_id")==e.deployment_qualification_id&&
                str(claim,"product")=="btx-cryptocore"&&str(claim,"profile_id")=="BTX-APPROVED-1"&&
                str(claim,"certificate")=="5586"&&str(claim,"provider_version")==e.provider_version&&
                str(claim,"module_sha256")==e.module_sha256&&str(claim,"config_sha256")==e.config_sha256&&
                str(claim,"operating_environment")==e.operating_environment&&str(claim,"status")=="QUALIFIED"&&
                str(claim,"scope")=="provider-services"&&now>=0&&first<=static_cast<std::uint64_t>(now)&&
                last>static_cast<std::uint64_t>(now)&&last-first<=366ull*86400,
                "deployment qualification mismatch, expired, or revoked");
        verify_build_identity(p,build_binding(claim["build_binding"]));
        auto acceptance_bytes=readfile(str(claim,"release_acceptance_file"),1024*1024,false,true);
        require(hex(p.hash(Digest::Sha384,acceptance_bytes))==str(claim,"release_acceptance_sha384"),"release acceptance integrity");
        auto acceptance=parse({acceptance_bytes.begin(),acceptance_bytes.end()});
        shape(acceptance,{"format","product","channel","version_counter","manifest_sha384","accepted_at_ms","expires_at_ms","approved_verifier","build_bindings","provider_policy_digest_algorithm","provider_policy_sha384"});
        require(str(acceptance,"format")=="BTXCC-ACCEPTED-RELEASE-2"&&str(acceptance,"product")=="btx-cryptocore"&&
                num(acceptance,"version_counter")==num(claim,"release_counter")&&num(claim,"release_counter")>0&&
                str(acceptance,"manifest_sha384")==str(claim,"release_manifest_sha384")&&
                acceptance["approved_verifier"].isBool()&&acceptance["approved_verifier"].get_bool()&&
                str(acceptance,"provider_policy_digest_algorithm")=="BTXCC-PROVIDER-POLICY-1"&&
                str(acceptance,"provider_policy_sha384")==provider_policy_digest(p,m)&&
                num(acceptance,"accepted_at_ms")<=static_cast<std::uint64_t>(now)*1000&&
                num(acceptance,"expires_at_ms")>static_cast<std::uint64_t>(now)*1000&&acceptance["build_bindings"].isArray(),
                "release is not authenticated, current and accepted");
        bool found=false;for(const auto& binding:acceptance["build_bindings"].getValues())
            if(canonical(binding)==canonical(claim["build_binding"]))found=true;
        require(found,"qualified build is not in the accepted release");
        require(claim["services"].isArray()&&claim["services"].size()>0,"per-service qualification required");
        std::set<std::string> names;
        for(const auto& service:claim["services"].getValues()){
            shape(service,{"operation","approved_service_reference","key_provenance_policy"});
            require(!str(service,"operation").empty()&&names.insert(str(service,"operation")).second&&
                    !str(service,"approved_service_reference").empty()&&
                    str(service,"key_provenance_policy")=="GENERATED_OR_EXPLICITLY_QUALIFIED","service qualification binding");
        }
        v.pushKV("build_binding",claim["build_binding"]);v.pushKV("release_manifest_sha384",str(claim,"release_manifest_sha384"));
        v.pushKV("release_counter",num(claim,"release_counter"));v.pushKV("qualified_services",claim["services"]);
        v.pushKV("provider_policy_sha384",str(acceptance,"provider_policy_sha384"));
        qualified=true;
    }
    v.pushKV("deployment_qualified",qualified);v.pushKV("qualification_id",e.deployment_qualification_id);v.pushKV("module_sha256",e.module_sha256);v.pushKV("config_sha256",e.config_sha256);v.pushKV("operating_environment",e.operating_environment);return v;
}
UniValue execute(Provider& p,const UniValue& m,const std::string& op,const UniValue& a){
    if(op=="provider_policy_digest"){
        shape(a,{"manifest"});UniValue result(UniValue::VOBJ);
        result.pushKV("algorithm","BTXCC-PROVIDER-POLICY-1");
        result.pushKV("sha384",provider_policy_digest(p,a["manifest"]));return result;
    }
    UniValue r(UniValue::VOBJ);Vault vault{p,m};
    if(op=="status"){shape(a,{});r.pushKV("healthy",p.healthy());}
    else if(op=="build_identity"){shape(a,{});r=build_binding_json(capture_build_identity(p,p.mode()==Mode::Approved));}
    else if(op=="file_digest"){
        shape(a,{"path"});
#if defined(_WIN32)
        if(p.mode()==Mode::Approved)bad("approved file owner check is not available on Windows");
        auto path=utf8_path(str(a,"path"));require(path.is_absolute()&&path.lexically_normal()==path&&path.has_filename(),"absolute canonical path required");
        Fd parent(directory(path.parent_path(),false,false));
        HANDLE raw=CreateFileW(joined(parent.n,utf8_name(path)).c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);require(raw!=INVALID_HANDLE_VALUE,"digest file trust");Fd file(raw);
        BY_HANDLE_FILE_INFORMATION info{};FILE_BASIC_INFO basic{};
        require(GetFileInformationByHandle(file.n,&info)&&GetFileInformationByHandleEx(file.n,FileBasicInfo,&basic,sizeof(basic)),"digest file trust");
        ULONGLONG file_size=(static_cast<ULONGLONG>(info.nFileSizeHigh)<<32)|info.nFileSizeLow;
        require((info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)==0&&(info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==0&&info.nNumberOfLinks==1&&file_size<=(1ull<<40),"digest file trust");
        require_trusted(file.n,false);
        std::uint64_t total=0;auto digest=p.hash_stream(Digest::Sha384,[&](std::span<std::uint8_t> b){
            DWORD n=0;DWORD chunk=static_cast<DWORD>(std::min<std::size_t>(b.size(),1u<<20));require(ReadFile(file.n,b.data(),chunk,&n,nullptr),"digest file I/O");total+=n;return static_cast<std::size_t>(n);
        },std::max<std::uint64_t>(1,file_size));
        BY_HANDLE_FILE_INFORMATION after{};FILE_BASIC_INFO basic_after{};
        require(GetFileInformationByHandle(file.n,&after)&&GetFileInformationByHandleEx(file.n,FileBasicInfo,&basic_after,sizeof(basic_after))&&total==file_size&&same_identity(info,after)&&
                basic.LastWriteTime.QuadPart==basic_after.LastWriteTime.QuadPart&&basic.ChangeTime.QuadPart==basic_after.ChangeTime.QuadPart,"digest file changed");
        r.pushKV("sha384",hex(digest));r.pushKV("length",total);
#else
        std::filesystem::path path(str(a,"path"));Fd parent(directory(path.parent_path(),p.mode()==Mode::Approved));
        Fd file(openat(parent.n,path.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));struct stat st{},after{};
        require(file.n>=0&&fstat(file.n,&st)==0&&S_ISREG(st.st_mode)&&st.st_nlink==1&&!(st.st_mode&0022)&&
                (st.st_uid==0||(p.mode()!=Mode::Approved&&st.st_uid==geteuid()))&&st.st_size>=0&&st.st_size<=(1ll<<40),"digest file trust");
        std::uint64_t total=0;auto digest=p.hash_stream(Digest::Sha384,[&](std::span<std::uint8_t> b){
            ssize_t n;do{n=read(file.n,b.data(),b.size());}while(n<0&&errno==EINTR);require(n>=0,"digest file I/O");total+=n;return static_cast<std::size_t>(n);
        },std::max<std::uint64_t>(1,st.st_size));
        require(fstat(file.n,&after)==0&&total==static_cast<std::uint64_t>(st.st_size)&&st.st_ino==after.st_ino&&st.st_size==after.st_size&&
                mtime_of(st).tv_sec==mtime_of(after).tv_sec&&mtime_of(st).tv_nsec==mtime_of(after).tv_nsec&&
                ctime_of(st).tv_sec==ctime_of(after).tv_sec&&ctime_of(st).tv_nsec==ctime_of(after).tv_nsec,"digest file changed");
        r.pushKV("sha384",hex(digest));r.pushKV("length",total);
#endif
    }
    else if(op=="random"){shape(a,{"length"});auto n=num(a,"length");require(n>0&&n<=1024*1024,"random limit");auto bytes=p.random(n);r.pushKV("data_b64",b64(bytes));}
    else if(op=="digest"){shape(a,{"algorithm","data_b64"});require(str(a,"algorithm")=="SHA384","digest allowlist");r.pushKV("digest_b64",b64(p.hash(Digest::Sha384,field(a,"data_b64"))));}
    else if(op=="key_create")return vault.generate(a);
    else if(op=="key_import")return vault.import_key(a);
    else if(op=="key_destroy")return vault.destroy(a);
    else if(op=="sign"){
        shape(a,{"key_ref","algorithm","message_b64","context_b64"});auto message=field(a,"message_b64"),context=field(a,"context_b64",255);auto keyref=str(a,"key_ref"),algo=str(a,"algorithm");
        ref(keyref);
        if(btx::cryptocore::bridge::has_external_signer(m,keyref))return btx::cryptocore::bridge::external_sign(p,m,keyref,algo,message,context);
        auto doc=vault.load(keyref);if(str(doc["metadata"],"purpose")=="TREASURY_BCP1")require(message.size()==32&&context.empty()&&(algo=="ML-DSA-44"||algo=="SLH-DSA-SHAKE-128s"),"native custody signature semantics");
        auto key=vault.get(keyref,algo,context);r.pushKV("signature_b64",b64(p.sign(key,message,context)));
    }else if(op=="verify"){
        shape(a,{"algorithm","public_key_b64","message_b64","signature_b64","context_b64"});auto algorithm=algorithm_from_name(str(a,"algorithm"));auto pub=field(a,"public_key_b64",65536);
        // Native BCP/1 keys have fixed raw lengths; all other inputs must decode
        // as complete DER SubjectPublicKeyInfo. Algorithm is never inferred.
        const std::size_t raw_size=algorithm==Algorithm::MlDsa44?1312:algorithm==Algorithm::MlDsa87?2592:algorithm==Algorithm::SlhDsaShake128s?32:0;
        auto key=(raw_size&&pub.size()==raw_size)?p.import_public_raw(algorithm,pub):p.import_public_der(algorithm,pub);
        r.pushKV("valid",p.verify(key,field(a,"message_b64"),field(a,"signature_b64",65536),field(a,"context_b64",255)));
    }else if(op=="seal"){
        shape(a,{"key_b64","plaintext_b64","aad_b64"});auto raw=field(a,"key_b64",32);Secret key(raw);OPENSSL_cleanse(raw.data(),raw.size());auto box=p.seal(key,field(a,"plaintext_b64"),field(a,"aad_b64"));
        r.pushKV("nonce_b64",b64(box.nonce));r.pushKV("ciphertext_b64",b64(box.ciphertext));r.pushKV("tag_b64",b64(box.tag));
    }else if(op=="open"){
        shape(a,{"key_b64","nonce_b64","ciphertext_b64","tag_b64","aad_b64"});auto raw=field(a,"key_b64",32);Secret key(raw);OPENSSL_cleanse(raw.data(),raw.size());auto nonce=field(a,"nonce_b64",12),tag=field(a,"tag_b64",16);require(nonce.size()==12&&tag.size()==16,"AEAD shape");AeadBox box;std::copy(nonce.begin(),nonce.end(),box.nonce.begin());std::copy(tag.begin(),tag.end(),box.tag.begin());box.ciphertext=field(a,"ciphertext_b64");auto plain=p.open(key,box,field(a,"aad_b64"));r.pushKV("plaintext_b64",b64(plain));
    }else if(op=="wrap_key"||op=="unwrap_key"){
        if(op=="wrap_key")shape(a,{"kek_ref","key_b64"});else shape(a,{"kek_ref","wrapped_b64"});auto keyref=str(a,"kek_ref");ref(keyref);require(m["keks"].isObject()&&m["keks"].exists(keyref)&&m["keks"][keyref].isStr(),"unknown KEK reference");auto kek=secret_file(m["keks"][keyref].get_str());
        if(op=="wrap_key"){auto raw=field(a,"key_b64",32);Secret key(raw);OPENSSL_cleanse(raw.data(),raw.size());require(key.size()==32,"data key size");r.pushKV("wrapped_b64",b64(p.wrap_key(kek,key)));}
        else {auto key=p.unwrap_key(kek,field(a,"wrapped_b64",128));require(key.size()==32,"data key size");r.pushKV("key_b64",b64(key));}
    }else if(op=="pbkdf2"){
        shape(a,{"password_b64","salt_b64","iterations"});auto password=field(a,"password_b64",1024);Secret pw(password);OPENSSL_cleanse(password.data(),password.size());auto key=p.pbkdf2(pw,field(a,"salt_b64",64),num(a,"iterations"));r.pushKV("key_b64",b64(key));
    }else bad("operation not allowlisted");
    return r;
}
}
