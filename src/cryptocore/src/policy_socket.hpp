// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include "bridge_internal.hpp"
#if defined(_WIN32)
#if __has_include(<afunix.h>)
#include <afunix.h>
#endif
#include "win_trust.hpp"
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#endif
#include <limits>

// Policy socket paths have a deliberately different owner rule from private
// gateway key paths: the terminal directory belongs to the *configured policy
// UID*. No arbitrary third-party ancestor, writable directory or symlink is
// accepted. Inode and connected peer credentials are checked independently.
// Windows AF_UNIX has no SO_PEERCRED. After connect, the listening process
// id is read and its token user SID must match the configured policy owner.
inline int ConnectPolicySocket(const std::string& path, std::uint64_t policy_uid,
                               std::uint64_t policy_gid, unsigned int timeout_seconds=30)
{
#if defined(_WIN32)
    require(policy_uid<=0xffffffffull&&policy_gid<=0xffffffffull,"policy UID/GID range");
    const auto socket_path=utf8_path(path);
    require(socket_path.is_absolute()&&socket_path.lexically_normal()==socket_path,"canonical absolute policy socket path required");
    const auto wide=socket_path.wstring();
    require(!(wide.size()>=2&&wide[0]==L'\\'&&wide[1]==L'\\'),"local policy socket path required");
#if !defined(AF_UNIX)
    (void)timeout_seconds;
    bad("policy socket requires AF_UNIX; refusing a public address");
#else
    ensure_winsock();
    const auto encoded=socket_path.u8string();
    const auto narrow=std::string(reinterpret_cast<const char*>(encoded.data()),encoded.size());
    sockaddr_un addr{};addr.sun_family=AF_UNIX;require(narrow.size()+1<sizeof(addr.sun_path),"policy socket path too long");
    std::copy(narrow.begin(),narrow.end(),addr.sun_path);
    const SOCKET connected=socket(AF_UNIX,SOCK_STREAM,0);require(connected!=INVALID_SOCKET,"policy socket creation");
    struct SocketGuard{SOCKET n;~SocketGuard(){if(n!=INVALID_SOCKET)closesocket(n);}int release(){const SOCKET out=n;n=INVALID_SOCKET;return static_cast<int>(out);}} guard{connected};
    const DWORD milliseconds=static_cast<DWORD>(std::min<unsigned int>(timeout_seconds,4000000u))*1000u;
    const bool opted=setsockopt(connected,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&milliseconds),sizeof(milliseconds))==0&&
                     setsockopt(connected,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&milliseconds),sizeof(milliseconds))==0;
    require(policy_gid==policy_uid,"Windows policy peer is one owner SID");
    require(wintrust::owner_rid_is(socket_path,policy_uid),"policy socket owner mismatch");
    const bool linked=opted&&connect(connected,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0;
    require(linked,"policy unavailable");
    require(wintrust::owner_rid_is(socket_path,policy_uid),"policy socket changed while connecting");
#ifndef SIO_AF_UNIX_GETPEERPID
#define SIO_AF_UNIX_GETPEERPID _WSAIOR(IOC_VENDOR, 256)
#endif
    DWORD peer_pid=0; DWORD peer_bytes=0;
    require(WSAIoctl(connected,SIO_AF_UNIX_GETPEERPID,nullptr,0,&peer_pid,sizeof(peer_pid),&peer_bytes,nullptr,nullptr)==0&&
            peer_bytes==sizeof(peer_pid)&&peer_pid!=0,"policy peer pid");
    require(wintrust::process_user_rid_is(peer_pid,policy_uid),"policy peer credential mismatch");
    require(connected<=static_cast<SOCKET>(INT_MAX),"socket handle");
    return guard.release();
#endif
#else
    require(policy_uid<=std::numeric_limits<uid_t>::max()&&policy_gid<=std::numeric_limits<gid_t>::max(),"policy UID/GID range");
    const std::filesystem::path p(path);
    require(p.is_absolute()&&p.lexically_normal()==p,"canonical absolute policy socket path required");
    int current=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);require(current>=0,"policy path root");
    try {
        for(const auto& piece:p.parent_path().relative_path()){
            int next=openat(current,piece.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            require(next>=0,"policy directory unavailable");close(current);current=next;
            struct stat st{};require(fstat(current,&st)==0&&S_ISDIR(st.st_mode)&&!(st.st_mode&0022)&&
                (st.st_uid==0||st.st_uid==geteuid()||st.st_uid==policy_uid),"policy directory owner/permissions");
        }
        struct stat parent{},before{},after{};
        require(fstat(current,&parent)==0&&parent.st_uid==policy_uid&&parent.st_gid==policy_gid&&!(parent.st_mode&0007),"policy socket directory identity");
        require(fstatat(current,p.filename().c_str(),&before,AT_SYMLINK_NOFOLLOW)==0&&S_ISSOCK(before.st_mode)&&
                before.st_uid==policy_uid&&before.st_gid==policy_gid&&!(before.st_mode&0007),"untrusted policy socket");
        sockaddr_un addr{};addr.sun_family=AF_UNIX;require(path.size()<sizeof(addr.sun_path),"policy socket path too long");
        std::copy(path.begin(),path.end(),addr.sun_path);
#if defined(SOCK_CLOEXEC)
        int connected=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
#else
        int connected=socket(AF_UNIX,SOCK_STREAM,0);
        if(connected>=0){int flags=fcntl(connected,F_GETFD);if(flags<0||fcntl(connected,F_SETFD,flags|FD_CLOEXEC)!=0){close(connected);connected=-1;}}
#endif
        require(connected>=0,"policy socket creation");
        try {
#if defined(SO_NOSIGPIPE)
            int nosigpipe=1;require(setsockopt(connected,SOL_SOCKET,SO_NOSIGPIPE,&nosigpipe,sizeof(nosigpipe))==0,"policy socket timeout");
#endif
            timeval timeout{static_cast<time_t>(timeout_seconds),0};
            require(setsockopt(connected,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0&&
                    setsockopt(connected,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))==0,"policy socket timeout");
            require(connect(connected,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0,"policy unavailable");
            require(fstatat(current,p.filename().c_str(),&after,AT_SYMLINK_NOFOLLOW)==0&&before.st_dev==after.st_dev&&
                    before.st_ino==after.st_ino&&before.st_uid==after.st_uid&&before.st_gid==after.st_gid&&
                    before.st_mode==after.st_mode,"policy socket changed while connecting");
#ifdef SO_PEERCRED
            struct ucred credentials{};socklen_t length=sizeof(credentials);
            require(getsockopt(connected,SOL_SOCKET,SO_PEERCRED,&credentials,&length)==0&&
                    credentials.uid==policy_uid&&credentials.gid==policy_gid,"policy peer credential mismatch");
#else
            uid_t uid;gid_t gid;require(getpeereid(connected,&uid,&gid)==0&&uid==policy_uid&&gid==policy_gid,"policy peer credential mismatch");
#endif
            close(current);return connected;
        }catch(...){close(connected);throw;}
    }catch(...){close(current);throw;}
#endif
}
