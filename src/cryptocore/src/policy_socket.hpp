// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include "bridge_internal.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <limits>

// Policy socket paths have a deliberately different owner rule from private
// gateway key paths: the terminal directory belongs to the *configured policy
// UID*. No arbitrary third-party ancestor, writable directory or symlink is
// accepted. Inode and connected peer credentials are checked independently.
inline int ConnectPolicySocket(const std::string& path, std::uint64_t policy_uid,
                               std::uint64_t policy_gid, unsigned int timeout_seconds=30)
{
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
        int connected=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);require(connected>=0,"policy socket creation");
        try {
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
}
