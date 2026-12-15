// Copyright (c) 2026 The BTX developers. MIT license.
// Root-only deployment acceptance: real sockets and two unprivileged UIDs.
#include "../src/policy_socket.hpp"
#include <grp.h>
#include <csignal>
#include <pwd.h>
#include <sys/wait.h>
#include <thread>

namespace {
int assertions=0;
void check(bool value) { ++assertions; if(!value)throw std::runtime_error("policy socket assertion failed"); }
void send_ready(int fd,char ready) { if(write(fd,&ready,1)!=1)_exit(2);close(fd); }
pid_t listen_as(const std::string& path,uid_t owner,gid_t group,int ready_fd,bool impostor=false) {
    auto pid=fork();require(pid>=0,"fork server");if(pid)return pid;
    if(!impostor && (setgroups(0,nullptr)!=0||setgid(group)!=0||setuid(owner)!=0)) { send_ready(ready_fd,'S');_exit(77); }
    Fd socket_fd(socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0));if(socket_fd.n<0){send_ready(ready_fd,'S');_exit(77);}
    sockaddr_un addr{};addr.sun_family=AF_UNIX;std::copy(path.begin(),path.end(),addr.sun_path);
    if(bind(socket_fd.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))!=0){send_ready(ready_fd,'E');_exit(2);}
    if(impostor&&chown(path.c_str(),owner,group)!=0){send_ready(ready_fd,'E');_exit(2);}
    chmod(path.c_str(),0660);if(listen(socket_fd.n,8)!=0){send_ready(ready_fd,'E');_exit(2);}
    send_ready(ready_fd,'Y');
    while(true){Fd peer(accept(socket_fd.n,nullptr,nullptr));if(peer.n<0)_exit(2);char data='P';(void)send(peer.n,&data,1,MSG_NOSIGNAL);}
}
bool connect_as(const std::string& path,uid_t gateway,gid_t gateway_group,uid_t policy,gid_t policy_group,bool success) {
    auto pid=fork();require(pid>=0,"fork client");if(!pid){
        if(setgroups(1,&policy_group)!=0||setgid(gateway_group)!=0||setuid(gateway)!=0)_exit(77);
        try{Fd socket_fd(ConnectPolicySocket(path,policy,policy_group,2));char value=0;bool reply=recv(socket_fd.n,&value,1,0)==1&&value=='P';_exit(success&&reply?0:2);}
        catch(const std::exception&){_exit(success?2:0);}
    }
    int status=0;require(waitpid(pid,&status,0)==pid,"client wait");return WIFEXITED(status)&&WEXITSTATUS(status)==0;
}
struct Cleanup {
    std::filesystem::path root;pid_t& server;
    ~Cleanup(){if(server>0){kill(server,SIGTERM);waitpid(server,nullptr,0);}std::error_code ignored;std::filesystem::remove_all(root,ignored);}
};
}
int main(){
    if(geteuid()!=0){std::cout<<"SKIP: separate-UID deployment test requires a privileged isolated runner\n";return 77;}
    try {
        uid_t policy_uid=30001,gateway_uid=30002;gid_t policy_gid=30001,gateway_gid=30002;
        if(auto* account=getpwnam("btx-policy"))policy_uid=account->pw_uid;
        if(auto* account=getpwnam("btx-gateway")){gateway_uid=account->pw_uid;gateway_gid=account->pw_gid;}
        if(auto* group=getgrnam("btx-crypto"))policy_gid=group->gr_gid;
        check(policy_uid!=0&&gateway_uid!=0&&policy_uid!=gateway_uid);
        std::string pattern="/run/btx-policy-test-XXXXXX";auto* created=mkdtemp(pattern.data());require(created,"test runtime directory");
        std::filesystem::path root(created),policy=root/"policy";chmod(root.c_str(),0755);std::filesystem::create_directory(policy);chown(policy.c_str(),policy_uid,policy_gid);chmod(policy.c_str(),0750);
        auto socket=(policy/"policy.sock").string();int ready[2];require(pipe(ready)==0,"ready pipe");auto server=listen_as(socket,policy_uid,policy_gid,ready[1]);Cleanup cleanup{root,server};close(ready[1]);char state=0;require(read(ready[0],&state,1)==1,"server readiness");close(ready[0]);
        if(state=='S'){int status;waitpid(server,&status,0);server=0;std::cout<<"SKIP: runner does not allow separate UIDs or AF_UNIX listeners\n";return 77;}
        check(state=='Y');
        try {
            check(connect_as(socket,gateway_uid,gateway_gid,policy_uid,policy_gid,true));
            check(connect_as(socket,gateway_uid,gateway_gid,gateway_uid,policy_gid,false));
            check(connect_as(socket,gateway_uid,gateway_gid,policy_uid,policy_gid+1,false));
            chmod(socket.c_str(),0666);check(connect_as(socket,gateway_uid,gateway_gid,policy_uid,policy_gid,false));chmod(socket.c_str(),0660);
            chmod(policy.c_str(),0770);check(connect_as(socket,gateway_uid,gateway_gid,policy_uid,policy_gid,false));chmod(policy.c_str(),0750);
            auto alias=root/"alias";std::filesystem::create_directory_symlink(policy,alias);check(connect_as((alias/"policy.sock").string(),gateway_uid,gateway_gid,policy_uid,policy_gid,false));
        }catch(...){throw;}
        kill(server,SIGTERM);waitpid(server,nullptr,0);server=0;std::filesystem::remove(socket);
        require(pipe(ready)==0,"impostor pipe");server=listen_as(socket,policy_uid,policy_gid,ready[1],true);close(ready[1]);require(read(ready[0],&state,1)==1&&state=='Y',"impostor readiness");close(ready[0]);
        // A matching socket inode owner is insufficient: SO_PEERCRED reveals
        // that the connected process is root, not the configured policy UID.
        check(connect_as(socket,gateway_uid,gateway_gid,policy_uid,policy_gid,false));
        kill(server,SIGTERM);waitpid(server,nullptr,0);server=0;
        std::cout<<"policy socket checks: "<<assertions<<"\n";return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
