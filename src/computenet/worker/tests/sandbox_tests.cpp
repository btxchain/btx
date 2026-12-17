// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/sandbox.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <iostream>

#ifdef __linux__
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

int main(){
#ifndef __linux__
    std::cout<<"BLOCKED: Linux sandbox unavailable\n";return 77;
#else
    using namespace computenet::worker::detail;
    const std::array<const char*,10> names={"host_file_open_denied","internet_socket_denied","execve_denied","process_clone_denied",
        "anonymous_memory_growth_denied","foreign_descriptor_read_denied","descriptor_duplication_denied","process_signalling_denied",
        "identity_change_denied","channel_receive_permitted"};
    cpu_set_t affinity;CPU_ZERO(&affinity);if(sched_getaffinity(0,sizeof(affinity),&affinity)!=0)return 77;
    int cpu=-1;for(int i=0;i<CPU_SETSIZE;++i)if(CPU_ISSET(i,&affinity)){cpu=i;break;}
    if(cpu<0)return 77;
    int passed=0,failed=0;
    for(std::size_t test=0;test<names.size();++test){
        int pair[2];if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)!=0)return 77;
        const int child_channel=fcntl(pair[1],F_DUPFD_CLOEXEC,16);
        if(child_channel<0)return 77;
        const int child=fork();if(child<0)return 77;
        if(child==0){
            const auto own_pid=getpid();const auto own_uid=getuid();
            if(dup3(child_channel,3,0)<0)_exit(77);
            const char* argv[]={"/bin/true",nullptr};const char* env[]={nullptr};
            SandboxLimits limits{cpu,128ULL*1024*1024,1000};
            if(!InstallCpuSandbox(limits))_exit(77);
            long result=0;errno=0;char byte=0;
            switch(test){
            case 0:result=syscall(SYS_openat,AT_FDCWD,"/etc/passwd",O_RDONLY,0);break;
            case 1:result=syscall(SYS_socket,AF_INET,SOCK_STREAM,0);break;
            case 2:result=syscall(SYS_execve,"/bin/true",argv,env);break;
            case 3:result=syscall(SYS_clone,SIGCHLD,nullptr,nullptr,nullptr,0);if(result==0)_exit(8);break;
            case 4:result=syscall(SYS_mmap,nullptr,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);break;
            case 5:result=syscall(SYS_read,99,&byte,1);break;
            case 6:result=syscall(SYS_dup3,3,99,0);break;
            case 7:result=syscall(SYS_kill,own_pid,0);break;
            case 8:result=syscall(SYS_setuid,own_uid);break;
            case 9:result=syscall(SYS_recvfrom,3,&byte,1,MSG_DONTWAIT,nullptr,nullptr);break;
            }
            const int code=errno;const std::uint8_t passed_probe=result==-1&&(test==9?(code==EAGAIN||code==EWOULDBLOCK):code==EPERM)?1:0;
            syscall(SYS_write,3,&passed_probe,sizeof(passed_probe));_exit(passed_probe?0:1);
        }
        close(pair[1]);close(child_channel);pollfd event{pair[0],POLLIN,0};const int ready=poll(&event,1,3000);
        std::uint8_t result=0;if(ready==1)recv(pair[0],&result,1,0);close(pair[0]);int status=0;waitpid(child,&status,0);
        if(WIFEXITED(status)&&WEXITSTATUS(status)==77){std::cout<<"BLOCKED sandbox installation\n";return 77;}
        if(result==1&&WIFEXITED(status)&&WEXITSTATUS(status)==0){++passed;std::cout<<"PASS "<<names[test]<<'\n';}
        else{++failed;std::cout<<"FAIL "<<names[test]<<" status="<<status<<'\n';}
    }
    std::cout<<"RESULT passed="<<passed<<" failed="<<failed<<" scope=kernel_syscall_boundary_for_fixed_cpu_engine\n";
    return failed?1:0;
#endif
}
