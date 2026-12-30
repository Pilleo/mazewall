#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "stack_slot_abi.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

bool read_remote(pid_t pid, uint64_t remote_addr, void* local_buf, std::size_t size) {
    std::size_t offset = 0;
    while (offset < size) {
        struct iovec local{static_cast<char*>(local_buf) + offset, size - offset};
        struct iovec remote{reinterpret_cast<void*>(remote_addr + offset), size - offset};
        const ssize_t n = ::process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

std::string read_line_from_fd(int fd) {
    std::string line;
    char ch = 0;
    while (line.size() < 4096) {
        const ssize_t n = ::read(fd, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0 || ch == '\n') break;
        line.push_back(ch);
    }
    return line;
}

struct TestGuard {
    std::string tmp_dir;
    std::string bootstrap_path;
    int to_child[2]{-1, -1};
    int from_child[2]{-1, -1};
    pid_t pid{-1};

    void close_fd(int& fd) noexcept {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }

    ~TestGuard() {
        close_fd(to_child[0]);
        close_fd(to_child[1]);
        close_fd(from_child[0]);
        close_fd(from_child[1]);
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            int status = 0;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            pid = -1;
        }
        if (!bootstrap_path.empty()) {
            ::unlink(bootstrap_path.c_str());
        }
        if (!tmp_dir.empty()) {
            ::rmdir(tmp_dir.c_str());
        }
    }
};

bool slice_in_pool(const std::string& pool, uint32_t off, uint16_t len, std::string_view& out) {
    if (static_cast<std::size_t>(off) + static_cast<std::size_t>(len) > pool.size()) {
        return false;
    }
    out = std::string_view(pool.data() + off, len);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "usage: stack_slot_primordial_module_test <java> <agent.so> <module_dir>\n";
        return 2;
    }
    const char* java_exe = argv[1];
    const char* agent_so = argv[2];
    const char* module_dir = argv[3];

    TestGuard guard;
    char dir_tmpl[] = "/tmp/mw-ss-mod-XXXXXX";
    char* tmp_dir = ::mkdtemp(dir_tmpl);
    if (tmp_dir == nullptr || ::chmod(tmp_dir, 0700) != 0) {
        std::cerr << "FAIL: failed to create secure temp dir\n";
        return 1;
    }
    guard.tmp_dir = tmp_dir;
    guard.bootstrap_path = guard.tmp_dir + "/bootstrap.mwss";
    const std::string agent_arg = std::string("-agentpath:") + agent_so + "=bootstrap=" + guard.bootstrap_path;

    if (::pipe(guard.to_child) != 0 || ::pipe(guard.from_child) != 0) {
        std::cerr << "FAIL: pipe failed\n";
        return 1;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        std::cerr << "FAIL: fork failed\n";
        return 1;
    }
    if (pid == 0) {
        ::close(guard.to_child[1]);
        ::close(guard.from_child[0]);
        ::dup2(guard.to_child[0], STDIN_FILENO);
        ::dup2(guard.from_child[1], STDOUT_FILENO);
        ::close(guard.to_child[0]);
        ::close(guard.from_child[1]);
        ::execl(
            java_exe,
            java_exe,
            "-Xcheck:jni",
            agent_arg.c_str(),
            "--module-path",
            module_dir,
            "-m",
            "mw.mod.test/mw.mod.test.ModWorkload",
            static_cast<char*>(nullptr));
        ::_exit(127);
    }
    guard.pid = pid;
    guard.close_fd(guard.to_child[0]);
    guard.close_fd(guard.from_child[1]);

    const std::string ready = read_line_from_fd(guard.from_child[0]);
    if (ready != "MOD_READY") {
        std::cerr << "FAIL: expected MOD_READY, got '" << ready << "'\n";
        return 1;
    }

    using namespace mazewall::stack_slot;
    const int bfd = ::open(guard.bootstrap_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (bfd < 0) {
        std::cerr << "FAIL: failed to open bootstrap file\n";
        return 1;
    }
    mw_stack_slot_bootstrap_v1 boot{};
    const ssize_t boot_read = ::read(bfd, &boot, sizeof(boot));
    ::close(bfd);
    if (boot_read != static_cast<ssize_t>(sizeof(boot)) ||
        boot.magic != kBootstrapMagic ||
        boot.version != kBootstrapVersion) {
        std::cerr << "FAIL: invalid bootstrap header\n";
        return 1;
    }

    uint32_t entry_count = 0;
    uint32_t str_used = 0;
    if (!read_remote(pid, boot.dict_addr + offsetof(mw_stack_dict_v1, entry_count), &entry_count, sizeof(entry_count)) ||
        !read_remote(pid, boot.dict_addr + offsetof(mw_stack_dict_v1, string_bytes_used), &str_used, sizeof(str_used))) {
        std::cerr << "FAIL: process_vm_readv failed for dict counts\n";
        return 1;
    }
    if (entry_count == 0 || entry_count > kMaxDictEntries || str_used == 0 || str_used > kMaxDictStringBytes) {
        std::cerr << "FAIL: invalid dict counts entry_count=" << entry_count << " str_used=" << str_used << "\n";
        return 1;
    }

    std::vector<mw_stack_dict_entry_v1> entries(entry_count);
    if (!read_remote(
            pid,
            boot.dict_addr + offsetof(mw_stack_dict_v1, entries),
            entries.data(),
            entries.size() * sizeof(mw_stack_dict_entry_v1))) {
        std::cerr << "FAIL: process_vm_readv failed for dict entries\n";
        return 1;
    }

    std::vector<char> pool(str_used);
    if (!read_remote(pid, boot.dict_addr + offsetof(mw_stack_dict_v1, strings), pool.data(), str_used)) {
        std::cerr << "FAIL: process_vm_readv failed for string pool\n";
        return 1;
    }
    const std::string pool_str(pool.data(), pool.size());

    // RandomAccessFile.open0 is bound during JVMTI_PHASE_PRIMORDIAL under --module-path.
    bool saw_raf_open0 = false;
    for (const auto& entry : entries) {
        std::string_view owner;
        std::string_view name;
        std::string_view desc;
        if (!slice_in_pool(pool_str, entry.owner_off, entry.owner_len, owner) ||
            !slice_in_pool(pool_str, entry.name_off, entry.name_len, name) ||
            !slice_in_pool(pool_str, entry.desc_off, entry.desc_len, desc)) {
            std::cerr << "FAIL: dict entry string slice out of bounds\n";
            return 1;
        }
        if (owner == "Ljava/io/RandomAccessFile;" &&
            name == "open0" &&
            desc == "(Ljava/lang/String;I)V") {
            saw_raf_open0 = true;
            break;
        }
    }

    guard.close_fd(guard.to_child[1]);
    guard.close_fd(guard.from_child[0]);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    guard.pid = -1;

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        std::cerr << "FAIL: child JVM did not exit cleanly (status=" << status << ")\n";
        return 1;
    }
    if (!saw_raf_open0) {
        std::cerr << "FAIL: missing exact (Ljava/io/RandomAccessFile;, open0, (Ljava/lang/String;I)V) entry in mw_stack_dict_v1\n";
        return 1;
    }
    std::puts("stack_slot_primordial_module_test: PASS");
    return 0;
}
