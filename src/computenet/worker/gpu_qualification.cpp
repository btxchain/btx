// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/sandbox.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <mutex>

#if defined(__linux__)
#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#endif

namespace computenet::worker::detail {
namespace {
#if defined(__linux__)
bool ElfProof(int fd) noexcept {
    unsigned char magic[4]{};
    return pread(fd, magic, sizeof(magic), 0) == static_cast<ssize_t>(sizeof(magic)) &&
           magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F';
}
bool RunOnce() noexcept {
    char exe[4096];
    const ssize_t length = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (length <= 0 || static_cast<std::size_t>(length) >= sizeof(exe) - 1) return false;
    exe[length] = 0;
    char* slash = std::strrchr(exe, '/');
    if (slash == nullptr || std::strchr(GPU_PROOF_BINARY, '/') != nullptr) return false;
    *slash = 0;
    if (std::strlen(exe) + 1 + std::strlen(GPU_PROOF_BINARY) + 1 > sizeof(exe)) return false;
    std::strcat(exe, "/");
    std::strcat(exe, GPU_PROOF_BINARY);
    const int fd = open(exe, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 3) {
        if (fd >= 0) close(fd);
        return false;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) != 0 ||
        (st.st_uid != 0 && st.st_uid != getuid()) || !ElfProof(fd)) {
        close(fd);
        return false;
    }
    const pid_t child = fork();
    if (child < 0) {
        close(fd);
        return false;
    }
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() <= 1) _exit(127);
        if (fd > 3 && syscall(SYS_close_range, 3U, static_cast<unsigned>(fd - 1), 0U) != 0) _exit(127);
        if (syscall(SYS_close_range, static_cast<unsigned>(fd + 1), ~0U, 0U) != 0) _exit(127);
        char* argv[] = {const_cast<char*>(GPU_PROOF_BINARY), nullptr};
        char* envp[] = {const_cast<char*>("LANG=C"), const_cast<char*>("LC_ALL=C"),
                        const_cast<char*>("BTX_CUDA_MATMUL_ISOLATION=1"), nullptr};
        syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH);
        _exit(127);
    }
    close(fd);
    const auto start = MonotonicNs();
    for (;;) {
        int status = 0;
        const pid_t got = waitpid(child, &status, WNOHANG);
        if (got == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (got < 0 && errno != EINTR) return false;
        const auto now = MonotonicNs();
        if (start == 0 || now == 0 || now < start || now - start > 180ULL * 1000000000ULL) {
            kill(child, SIGKILL);
            if (waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0) return true;
            return false;
        }
        timespec pause{0, 50'000'000};
        nanosleep(&pause, nullptr);
    }
}
std::once_flag gpu_isolation_once;
std::atomic<bool> gpu_isolation_passed{false};
#endif
} // namespace

bool GpuIsolationPassed() noexcept {
#if defined(__linux__)
    std::call_once(gpu_isolation_once, []() noexcept { gpu_isolation_passed.store(RunOnce()); });
    return gpu_isolation_passed.load();
#else
    return false;
#endif
}
} // namespace computenet::worker::detail
