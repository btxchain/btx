// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/sandbox.h>
#include <computenet/worker/wire.h>

#include <cerrno>
#include <climits>
#include <cstddef>

#ifdef __linux__
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#endif

namespace computenet::worker::detail {
bool SandboxPlatformSupported() noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    return true;
#else
    return false;
#endif
}
std::uint64_t MonotonicNs() noexcept {
#ifdef __linux__
    timespec value{};
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0 || value.tv_sec < 0) return 0;
    return static_cast<std::uint64_t>(value.tv_sec) * 1'000'000'000ULL + value.tv_nsec;
#else
    return 0;
#endif
}
std::uint64_t ProcessCpuNs() noexcept {
#ifdef __linux__
    timespec value{};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &value) != 0 || value.tv_sec < 0) return 0;
    return static_cast<std::uint64_t>(value.tv_sec) * 1'000'000'000ULL + value.tv_nsec;
#else
    return 0;
#endif
}
bool InstallCpuSandbox(const SandboxLimits& limits) noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    if (limits.cpu_id < 0 || limits.cpu_id >= CPU_SETSIZE || limits.memory_bytes < 64ULL*1024*1024 ||
        limits.memory_bytes > 1024ULL*1024*1024 || limits.maximum_active_ms == 0 || limits.maximum_active_ms > 3'600'000) return false;
    cpu_set_t cpus; CPU_ZERO(&cpus); CPU_SET(limits.cpu_id, &cpus);
    if (sched_setaffinity(0, sizeof(cpus), &cpus) != 0) return false;
    const rlimit address_space{limits.memory_bytes, limits.memory_bytes};
    const rlimit core{0, 0}, files{0, 0}, descriptors{4, 4}, processes{0, 0}, stack{8*1024*1024, 8*1024*1024};
    const auto seconds = static_cast<rlim_t>((limits.maximum_active_ms+999)/1000 + 2);
    const rlimit cpu{seconds, seconds};
    if (setrlimit(RLIMIT_AS, &address_space) != 0 || setrlimit(RLIMIT_CORE, &core) != 0 ||
        setrlimit(RLIMIT_FSIZE, &files) != 0 || setrlimit(RLIMIT_NOFILE, &descriptors) != 0 ||
        setrlimit(RLIMIT_NPROC, &processes) != 0 || setrlimit(RLIMIT_STACK, &stack) != 0 ||
        setrlimit(RLIMIT_CPU, &cpu) != 0 || setpriority(PRIO_PROCESS, 0, 10) != 0) return false;
    if (prctl(PR_SET_DUMPABLE, 0) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    umask(077);
    if (chdir("/") != 0) return false;
    // The only remaining descriptor is the authenticated parent channel. Neither
    // token, executable, wallet/cookie, journal nor stdio is accessible afterward.
    close(0); close(1); close(2);
    if (syscall(SYS_close_range, 4U, UINT_MAX, 0U) != 0) return false;

    constexpr auto deny = SECCOMP_RET_ERRNO | static_cast<unsigned int>(EPERM);
#if defined(__x86_64__)
    constexpr auto arch = AUDIT_ARCH_X86_64;
#else
    constexpr auto arch = AUDIT_ARCH_AARCH64;
#endif
#define CN_ALLOW_SYSCALL(number) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define CN_CHANNEL_SYSCALL(number) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 4), \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])), \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, CHANNEL_FD, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW), \
    BPF_STMT(BPF_RET | BPF_K, deny)
    const sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
#if defined(__x86_64__)
        // x32 uses a different ABI under the same architecture identifier.
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
        CN_CHANNEL_SYSCALL(SYS_read),
        CN_CHANNEL_SYSCALL(SYS_write),
        CN_CHANNEL_SYSCALL(SYS_sendto),
        CN_CHANNEL_SYSCALL(SYS_recvfrom),
#ifdef SYS_poll
        CN_ALLOW_SYSCALL(SYS_poll),
#endif
        CN_ALLOW_SYSCALL(SYS_ppoll),
        CN_ALLOW_SYSCALL(SYS_clock_gettime),
        CN_ALLOW_SYSCALL(SYS_exit),
        CN_ALLOW_SYSCALL(SYS_exit_group),
        CN_ALLOW_SYSCALL(SYS_rt_sigreturn),
        CN_ALLOW_SYSCALL(SYS_restart_syscall),
        BPF_STMT(BPF_RET | BPF_K, deny),
    };
#undef CN_ALLOW_SYSCALL
#undef CN_CHANNEL_SYSCALL
    const sock_fprog program{static_cast<unsigned short>(sizeof(filter)/sizeof(filter[0])), const_cast<sock_filter*>(filter)};
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0;
#else
    (void)limits;
    return false;
#endif
}
} // namespace computenet::worker::detail
