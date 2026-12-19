// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/sandbox.h>
#include <computenet/worker/wire.h>

#include <cerrno>
#include <climits>
#include <cstddef>

#ifdef __linux__
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#ifndef O_PATH
#define O_PATH 010000000
#endif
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

namespace {
const char* gpu_sandbox_refusal = "gpu sandbox refused";
bool Refuse(const char* why) noexcept {
    gpu_sandbox_refusal = why;
    return false;
}
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && defined(LANDLOCK_ACCESS_FS_IOCTL_DEV)
bool FdPath(int fd, char* dst, std::size_t dst_size) noexcept {
    char proc[64];
    if (std::snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd) <= 0) return false;
    const ssize_t n = readlink(proc, dst, dst_size - 1);
    if (n <= 0 || static_cast<std::size_t>(n) >= dst_size - 1) return false;
    dst[n] = 0;
    return std::strstr(dst, "/../") == nullptr;
}
bool HasPrefix(const char* path, const char* prefix) noexcept {
    const std::size_t n = std::strlen(prefix);
    return std::strncmp(path, prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}
bool ForbiddenTree(const char* path) noexcept {
    return std::strcmp(path, "/") == 0 || HasPrefix(path, "/home") || HasPrefix(path, "/tmp") || HasPrefix(path, "/dev") ||
           HasPrefix(path, "/proc") || HasPrefix(path, "/sys") || HasPrefix(path, "/run") || HasPrefix(path, "/var") ||
           HasPrefix(path, "/root") || HasPrefix(path, "/etc") || HasPrefix(path, "/boot");
}
bool StandardLoader(const char* dir) noexcept {
    return HasPrefix(dir, "/usr/lib") || HasPrefix(dir, "/usr/lib64") || HasPrefix(dir, "/lib") || HasPrefix(dir, "/lib64") ||
           HasPrefix(dir, "/usr/local/lib") || HasPrefix(dir, "/usr/local/lib64") || HasPrefix(dir, "/usr/local/cuda") ||
           HasPrefix(dir, "/opt/cuda");
}
bool IsPinnedNvidia(const char* path) noexcept {
    if (std::strcmp(path, "/dev/nvidiactl") == 0 || std::strcmp(path, "/dev/nvidia-uvm") == 0 ||
        std::strcmp(path, "/dev/nvidia-uvm-tools") == 0 || std::strcmp(path, "/dev/nvidia0") == 0 ||
        std::strcmp(path, "/dev/nvidia-modeset") == 0) return true;
    constexpr const char* caps = "/dev/nvidia-caps/nvidia-cap";
    const std::size_t n = std::strlen(caps);
    return std::strncmp(path, caps, n) == 0 && path[n] != '\0' && std::strchr(path + n, '/') == nullptr;
}
bool AddRule(int ruleset, int fd, std::uint64_t access) noexcept {
    landlock_path_beneath_attr under{};
    under.allowed_access = access;
    under.parent_fd = fd;
    return syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &under, 0) == 0;
}
bool GrantNvidia(int ruleset, const char* path, bool required) noexcept {
    const int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) return required ? Refuse("nvidia device node missing") : true;
    struct stat st{};
    char got[128];
    const bool pinned = fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) && FdPath(fd, got, sizeof(got)) && IsPinnedNvidia(got);
    const bool added = pinned && AddRule(ruleset, fd, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV);
    close(fd);
    if (!pinned) return required ? Refuse("nvidia device node is not a pinned character device") : true;
    return added ? true : Refuse("landlock rejected a nvidia device rule");
}
bool GrantMem(int ruleset, const char* path, unsigned major, unsigned minor, std::uint64_t access) noexcept {
    const int fd = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return true;
    struct stat st{};
    char got[64];
    const bool match = fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) && gnu_dev_major(st.st_rdev) == major &&
                       gnu_dev_minor(st.st_rdev) == minor && FdPath(fd, got, sizeof(got)) && std::strcmp(got, path) == 0;
    const bool added = match && AddRule(ruleset, fd, access);
    close(fd);
    if (!match) return Refuse("memory device node is not the expected character device");
    return added ? true : Refuse("landlock rejected a memory device rule");
}
bool GrantDir(int ruleset, const char* path) noexcept {
    int fd = open(path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    char got[512];
    const bool match = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && FdPath(fd, got, sizeof(got)) && std::strcmp(got, path) == 0;
    const bool added = match && AddRule(ruleset, fd, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR);
    close(fd);
    return added;
}
bool GrantFile(int ruleset, const char* path) noexcept {
    const int fd = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    char got[512];
    const bool match = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && FdPath(fd, got, sizeof(got)) && std::strcmp(got, path) == 0;
    const bool added = match && AddRule(ruleset, fd, LANDLOCK_ACCESS_FS_READ_FILE);
    close(fd);
    return added;
}
bool GrantCaps(int ruleset) noexcept {
    const int dir = open("/dev/nvidia-caps", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return true;
    char got[64];
    if (!FdPath(dir, got, sizeof(got)) || std::strcmp(got, "/dev/nvidia-caps") != 0) {
        close(dir);
        return Refuse("nvidia-caps directory is not the pinned device directory");
    }
    DIR* listing = fdopendir(dir);
    if (!listing) {
        close(dir);
        return true;
    }
    bool ok = true;
    for (struct dirent* ent = readdir(listing); ent != nullptr; ent = readdir(listing)) {
        const char* name = ent->d_name;
        if (std::strncmp(name, "nvidia-cap", 10) != 0 || std::strchr(name, '/') != nullptr) continue;
        const int fd = openat(dir, name, O_PATH | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        struct stat st{};
        char node[128];
        const bool pinned = fstat(fd, &st) == 0 && S_ISCHR(st.st_mode) && FdPath(fd, node, sizeof(node)) && IsPinnedNvidia(node);
        if (!pinned) { close(fd); continue; }
        const bool added = AddRule(ruleset, fd, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV);
        close(fd);
        if (!added) { ok = false; break; }
    }
    closedir(listing);
    return ok ? true : Refuse("nvidia capability node could not be sealed");
}
bool ParentDir(const char* file, char* dst, std::size_t dst_size) noexcept {
    const char* slash = std::strrchr(file, '/');
    if (slash == nullptr || slash == file) return false;
    const std::size_t n = static_cast<std::size_t>(slash - file);
    if (n + 1 > dst_size) return false;
    std::memcpy(dst, file, n);
    dst[n] = 0;
    return std::strstr(dst, "/../") == nullptr;
}
bool Seen(char dirs[][512], int count, const char* dir) noexcept {
    for (int i = 0; i < count; ++i) if (std::strcmp(dirs[i], dir) == 0) return true;
    return false;
}
bool InstallGpuSeccomp() noexcept {
    constexpr unsigned cap = 192;
    sock_filter filter[cap];
    unsigned n = 0;
    const unsigned deny = SECCOMP_RET_ERRNO | static_cast<unsigned>(EPERM);
    const unsigned kill = SECCOMP_RET_KILL_PROCESS;
    const auto stmt = [&](unsigned code, unsigned k) noexcept {
        if (n >= cap) return false;
        sock_filter insn{};
        insn.code = static_cast<unsigned short>(code);
        insn.k = k;
        filter[n++] = insn;
        return true;
    };
    const auto jump = [&](unsigned code, unsigned k, unsigned jt, unsigned jf) noexcept {
        if (n >= cap) return false;
        sock_filter insn{};
        insn.code = static_cast<unsigned short>(code);
        insn.jt = static_cast<unsigned char>(jt);
        insn.jf = static_cast<unsigned char>(jf);
        insn.k = k;
        filter[n++] = insn;
        return true;
    };
    const auto deny_nr = [&](long nr) noexcept {
        return jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(nr), 0, 1) && stmt(BPF_RET | BPF_K, deny);
    };
#if defined(__x86_64__)
    constexpr auto arch = AUDIT_ARCH_X86_64;
#else
    constexpr auto arch = AUDIT_ARCH_AARCH64;
#endif
    if (!stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)) ||
        !jump(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0) ||
        !stmt(BPF_RET | BPF_K, kill) ||
        !stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr))) return false;
#if defined(__x86_64__)
    if (!jump(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1) || !stmt(BPF_RET | BPF_K, kill)) return false;
#endif
    std::uint32_t namespaces = CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWCGROUP | CLONE_NEWUTS;
#ifdef CLONE_NEWTIME
    namespaces |= CLONE_NEWTIME;
#endif
    // clone3 passes its flags in memory, which seccomp cannot read, so the
    // namespace check below could not apply to it. Answer ENOSYS: glibc then
    // falls back to clone for threads, and clone is checked.
    if (!jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1) ||
        !stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | static_cast<unsigned>(ENOSYS))) return false;
    if (!jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 4) ||
        !stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])) ||
        !jump(BPF_JMP | BPF_JSET | BPF_K, namespaces, 0, 1) ||
        !stmt(BPF_RET | BPF_K, deny) ||
        !stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) return false;
    const auto self = static_cast<unsigned>(getpid());
    // Signals with a queued payload reach other processes like kill does, so
    // they get the same rule as tgkill: this process only.
    const long self_only[] = {SYS_tgkill, SYS_rt_sigqueueinfo, SYS_rt_tgsigqueueinfo};
    for (const long nr : self_only) {
        if (!jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(nr), 0, 4) ||
            !stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])) ||
            !jump(BPF_JMP | BPF_JEQ | BPF_K, self, 0, 1) ||
            !stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) ||
            !stmt(BPF_RET | BPF_K, deny)) return false;
    }
    const long blocked[] = {
        SYS_execve, SYS_execveat, SYS_socket, SYS_connect, SYS_bind, SYS_listen, SYS_accept, SYS_accept4,
        SYS_sendto, SYS_recvfrom, SYS_sendmsg, SYS_recvmsg, SYS_shutdown, SYS_socketpair, SYS_getsockopt, SYS_setsockopt,
        SYS_mknodat, SYS_mount, SYS_umount2, SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev,
        SYS_unshare, SYS_setns, SYS_kill, SYS_tkill, SYS_bpf, SYS_perf_event_open, SYS_init_module, SYS_delete_module,
        SYS_kexec_load, SYS_open_by_handle_at, SYS_memfd_create, SYS_io_uring_setup, SYS_io_uring_enter,
        SYS_keyctl, SYS_add_key, SYS_request_key
#ifdef SYS_mknod
        // aarch64 has mknodat only.
        , SYS_mknod
#endif
#ifdef SYS_sendmmsg
        , SYS_sendmmsg
#endif
#ifdef SYS_recvmmsg
        , SYS_recvmmsg
#endif
#ifdef SYS_pivot_root
        , SYS_pivot_root
#endif
#ifdef SYS_move_mount
        , SYS_move_mount
#endif
#ifdef SYS_fsopen
        , SYS_fsopen
#endif
#ifdef SYS_fsconfig
        , SYS_fsconfig
#endif
#ifdef SYS_fsmount
        , SYS_fsmount
#endif
#ifdef SYS_fspick
        , SYS_fspick
#endif
#ifdef SYS_open_tree
        , SYS_open_tree
#endif
#ifdef SYS_mount_setattr
        , SYS_mount_setattr
#endif
#ifdef SYS_io_uring_register
        , SYS_io_uring_register
#endif
#ifdef SYS_pidfd_send_signal
        , SYS_pidfd_send_signal
#endif
#ifdef SYS_userfaultfd
        , SYS_userfaultfd
#endif
#ifdef SYS_kexec_file_load
        , SYS_kexec_file_load
#endif
#ifdef SYS_finit_module
        , SYS_finit_module
#endif
#ifdef SYS_reboot
        , SYS_reboot
#endif
#ifdef SYS_swapon
        , SYS_swapon
#endif
#ifdef SYS_swapoff
        , SYS_swapoff
#endif
#ifdef SYS_sethostname
        , SYS_sethostname
#endif
#ifdef SYS_setdomainname
        , SYS_setdomainname
#endif
    };
    for (const long nr : blocked) if (!deny_nr(nr)) return false;
    if (!stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)) return false;
    const sock_fprog program{static_cast<unsigned short>(n), filter};
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0;
}
bool InstallGpuSandboxLinux() noexcept {
    // Fresh proof image: drop inherited descriptors before the driver is pinned.
    if (syscall(SYS_close_range, 3U, UINT_MAX, 0U) != 0) return Refuse("inherited descriptors could not be closed");
    if (dlopen("libcuda.so.1", RTLD_NOW | RTLD_GLOBAL) == nullptr) return Refuse("libcuda.so.1 could not be pinned");
    const char* optional_sons[] = {
        "libcublasLt.so.12", "libcublasLt.so.13", "libcublas.so.12", "libcublas.so.13",
        "libnvJitLink.so.12", "libnvJitLink.so.13", "libcudart.so.12", "libcudart.so.13",
        "libnvidia-ptxjitcompiler.so.1", "libnvidia-ml.so.1"};
    for (const char* son : optional_sons) dlopen(son, RTLD_NOW | RTLD_GLOBAL);
    char dirs[32][512];
    char files[96][512];
    int ndirs = 0, nfiles = 0;
    char cuda_dir[512]{};
    bool have_cuda = false;
    FILE* maps = std::fopen("/proc/self/maps", "r");
    if (maps == nullptr) return Refuse("loader maps could not be read");
    char line[768];
    while (std::fgets(line, sizeof(line), maps) != nullptr) {
        if (std::strchr(line, '\n') == nullptr) {
            int discarded = 0;
            while ((discarded = std::fgetc(maps)) != EOF && discarded != '\n') {}
            continue;
        }
        char* path = std::strrchr(line, ' ');
        if (path == nullptr) continue;
        while (*path == ' ') ++path;
        if (*path != '/' || std::strstr(path, " (deleted)") != nullptr || std::strstr(path, "/../") != nullptr) continue;
        char* nl = std::strchr(path, '\n');
        if (nl != nullptr) *nl = 0;
        if (ForbiddenTree(path) || std::strlen(path) >= 512) continue;
        if (nfiles >= 96) { std::fclose(maps); return Refuse("too many mapped loader files"); }
        std::memcpy(files[nfiles], path, std::strlen(path) + 1);
        ++nfiles;
        char parent[512];
        if (!ParentDir(path, parent, sizeof(parent)) || ForbiddenTree(parent)) continue;
        const char* base = std::strrchr(path, '/');
        if (base != nullptr && std::strncmp(base + 1, "libcuda.so", 10) == 0) {
            std::memcpy(cuda_dir, parent, std::strlen(parent) + 1);
            have_cuda = true;
        }
        if (!StandardLoader(parent) || Seen(dirs, ndirs, parent)) continue;
        if (ndirs >= 32) { std::fclose(maps); return Refuse("too many loader directories"); }
        std::memcpy(dirs[ndirs], parent, std::strlen(parent) + 1);
        ++ndirs;
    }
    std::fclose(maps);
    if (!have_cuda || ForbiddenTree(cuda_dir)) return Refuse("libcuda.so.1 was not mapped from a loader directory");
    if (!Seen(dirs, ndirs, cuda_dir)) {
        if (ndirs >= 32) return Refuse("too many loader directories");
        std::memcpy(dirs[ndirs], cuda_dir, std::strlen(cuda_dir) + 1);
        ++ndirs;
    }
    landlock_ruleset_attr attr{};
    attr.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
                             LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                             LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
                             LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                             LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE |
                             LANDLOCK_ACCESS_FS_IOCTL_DEV;
    attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
    const long abi = syscall(SYS_landlock_create_ruleset, nullptr, static_cast<std::size_t>(0), LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 5) return Refuse("landlock ABI cannot restrict device ioctl");
#if defined(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET) && defined(LANDLOCK_SCOPE_SIGNAL)
    std::size_t attr_size = offsetof(landlock_ruleset_attr, scoped);
    if (abi >= 6) {
        attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
        attr_size = sizeof(attr);
    }
    long ruleset = syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0);
    if (ruleset < 0 && abi >= 6) {
        attr.scoped = 0;
        ruleset = syscall(SYS_landlock_create_ruleset, &attr, offsetof(landlock_ruleset_attr, scoped), 0);
    }
#else
    long ruleset = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
#endif
    if (ruleset < 0) return Refuse("landlock ruleset rejected");
    const int rules = static_cast<int>(ruleset);
    bool cuda_dir_granted = false;
    for (int i = 0; i < ndirs; ++i) {
        if (!GrantDir(rules, dirs[i])) {
            if (std::strcmp(dirs[i], cuda_dir) == 0) { close(rules); return Refuse("libcuda directory could not be sealed"); }
            continue;
        }
        if (std::strcmp(dirs[i], cuda_dir) == 0) cuda_dir_granted = true;
    }
    if (!cuda_dir_granted) { close(rules); return Refuse("libcuda directory could not be sealed"); }
    for (int i = 0; i < nfiles; ++i) GrantFile(rules, files[i]);
    const char* info_dirs[] = {"/proc/driver/nvidia", "/sys/module/nvidia", "/sys/bus/pci", "/sys/devices/system/node", "/sys/devices/system/cpu"};
    for (const char* dir : info_dirs) GrantDir(rules, dir);
    const char* info_files[] = {"/proc/cpuinfo", "/proc/meminfo", "/proc/stat", "/proc/self/maps", "/proc/self/status", "/proc/self/auxv"};
    for (const char* file : info_files) GrantFile(rules, file);
    if (!GrantNvidia(rules, "/dev/nvidiactl", true) || !GrantNvidia(rules, "/dev/nvidia-uvm", true) ||
        !GrantNvidia(rules, "/dev/nvidia0", true) || !GrantNvidia(rules, "/dev/nvidia-modeset", true) ||
        !GrantNvidia(rules, "/dev/nvidia-uvm-tools", false) || !GrantCaps(rules) ||
        !GrantMem(rules, "/dev/null", 1, 3, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE) ||
        !GrantMem(rules, "/dev/zero", 1, 5, LANDLOCK_ACCESS_FS_READ_FILE) ||
        !GrantMem(rules, "/dev/urandom", 1, 9, LANDLOCK_ACCESS_FS_READ_FILE)) {
        close(rules);
        return false;
    }
    // A new netns is defense in depth when the process may create one. Socket
    // creation is denied below either way, and no TCP port is added above.
    syscall(SYS_unshare, CLONE_NEWNET);
    if (prctl(PR_SET_DUMPABLE, 0) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        close(rules);
        return Refuse("no_new_privs was rejected");
    }
    if (syscall(SYS_landlock_restrict_self, rules, 0) != 0) {
        close(rules);
        return Refuse("landlock restrict failed");
    }
    close(rules);
    if (!InstallGpuSeccomp()) return Refuse("seccomp filter rejected");
    return true;
}
#endif
} // namespace

const char* GpuSandboxRefusal() noexcept { return gpu_sandbox_refusal; }

bool InstallGpuSandbox() noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && defined(LANDLOCK_ACCESS_FS_IOCTL_DEV)
    return InstallGpuSandboxLinux();
#else
    return Refuse("platform cannot enforce nvidia device ioctl");
#endif
}
} // namespace computenet::worker::detail
