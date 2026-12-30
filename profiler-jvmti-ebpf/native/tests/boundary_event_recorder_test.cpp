#include "boundary_event_recorder.hpp"

#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

using mazewall::profiler::BoundaryEventKind;
using mazewall::profiler::BoundaryEventRecorder;

namespace {

std::uint64_t g_clock = 1000;

bool fake_clock(std::uint64_t& nanos) noexcept {
    nanos = g_clock++;
    return true;
}

std::int64_t fake_tid() noexcept { return 4242; }

bool fake_reader(std::uint64_t pointer, char* out, std::uint32_t& length) noexcept {
    if (pointer == 0) return false;
    const auto* str = reinterpret_cast<const char*>(pointer);
    const std::size_t len = std::strlen(str);
    if (len == 0 || len >= 256) return false;
    std::memcpy(out, str, len + 1);
    length = static_cast<std::uint32_t>(len + 1);
    return true;
}

std::uint32_t u32(const std::vector<unsigned char>& bytes, std::size_t offset) {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= std::uint32_t(bytes[offset + i]) << (8 * i);
    return v;
}

std::uint64_t u64(const std::vector<unsigned char>& bytes, std::size_t offset) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= std::uint64_t(bytes[offset + i]) << (8 * i);
    return v;
}

std::vector<unsigned char> read_all(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    assert(in.good());
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

} // namespace

int main() {
    char dir_pattern[] = "/tmp/mzbe-unit-test-XXXXXX";
    const char* created = ::mkdtemp(dir_pattern);
    assert(created != nullptr);
    const std::filesystem::path temp_dir(created);
    struct ScopedTempDir {
        std::filesystem::path path;
        ~ScopedTempDir() {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    } cleanup{temp_dir};

    {
        BoundaryEventRecorder recorder(8, fake_clock, fake_tid, fake_reader);
        auto* bridge = recorder.reserve_bridge();
        assert(bridge != nullptr);

        // 1. unlinkat0 with path + dirfd
        const char* unlink_path = "/tmp/a.txt";
        auto unlink_in = recorder.init_input(bridge, BoundaryEventKind::unlinkat0);
        unlink_in.dirfd1 = -100;
        unlink_in.arg1 = 0;
        recorder.capture_path1(unlink_in, reinterpret_cast<std::uint64_t>(unlink_path));
        errno = ENOENT;
        mazewall::profiler::invoke_boundary_event(&recorder, unlink_in, 101, 10, true, []() { errno = EACCES; });
        assert(errno == EACCES);

        // 2. renameat0 with two paths + dirfds
        const char* from = "/tmp/old";
        const char* to = "/tmp/new";
        auto ren_in = recorder.init_input(bridge, BoundaryEventKind::renameat0);
        ren_in.dirfd1 = 5;
        ren_in.dirfd2 = 6;
        recorder.capture_path1(ren_in, reinterpret_cast<std::uint64_t>(from));
        recorder.capture_path2(ren_in, reinterpret_cast<std::uint64_t>(to));
        mazewall::profiler::invoke_boundary_event(&recorder, ren_in, 102, 10, true, []() {});

        // 3. net_connect0 with IPv4
        const unsigned char ipv4[4] = {127, 0, 0, 1};
        auto conn_in = recorder.init_input(bridge, BoundaryEventKind::net_connect0);
        recorder.set_addr(conn_in, ipv4, 4, 8080);
        const int rc = mazewall::profiler::invoke_boundary_event(&recorder, conn_in, 103, 10, true, []() {
            errno = EINPROGRESS;
            return -2;
        });
        assert(rc == -2);
        assert(errno == EINPROGRESS);

        // 4. process_fork_and_exec with prog bytes + arg_block
        const char prog[] = "/bin/echo";
        const char args[] = {'h', 'e', 'l', 'l', 'o', '\0', 'w', 'o', 'r', 'l', 'd', '\0'};
        auto exec_in = recorder.init_input(bridge, BoundaryEventKind::process_fork_and_exec);
        recorder.set_path1_bytes(exec_in, prog, sizeof(prog) - 1);
        recorder.set_exec_arg_block(exec_in, args, sizeof(args), 2);
        assert(exec_in.failures == 0);
        assert(exec_in.arg1 == 2);
        assert(exec_in.dirfd2 == 0);
        assert(exec_in.path2_length == sizeof(args));
        const int pid = mazewall::profiler::invoke_boundary_event(&recorder, exec_in, 104, 10, true, []() { return 777; });
        assert(pid == 777);

        // 5. unix_domain_connect0 with path
        const char uds_path[] = "/tmp/test.sock";
        auto uds_conn_in = recorder.init_input(bridge, BoundaryEventKind::unix_domain_connect0);
        recorder.set_unix_addr(uds_conn_in, uds_path, sizeof(uds_path) - 1);
        assert(uds_conn_in.failures == 0);
        assert(uds_conn_in.addr_family == BoundaryEventRecorder::family_unix);
        assert(uds_conn_in.addr_len == sizeof(uds_path) - 1);
        mazewall::profiler::invoke_boundary_event(&recorder, uds_conn_in, 105, 10, true, []() { return 0; });

        // 6. unix_domain_bind0 with empty/unnamed path
        auto uds_bind_in = recorder.init_input(bridge, BoundaryEventKind::unix_domain_bind0);
        recorder.set_unix_addr(uds_bind_in, nullptr, 0);
        assert(uds_bind_in.failures == 0);
        assert(uds_bind_in.addr_family == BoundaryEventRecorder::family_unix);
        assert(uds_bind_in.addr_len == 0);
        assert(uds_bind_in.path1_length == 0);
        mazewall::profiler::invoke_boundary_event(&recorder, uds_bind_in, 106, 10, true, []() {});

        const auto out = temp_dir / "events.mzbe";
        assert(recorder.write(out.string(), 0x4d5a, true));

        const auto bytes = read_all(out);
        assert(bytes.size() == BoundaryEventRecorder::header_size + 6 * BoundaryEventRecorder::record_size);
        assert(std::memcmp(bytes.data(), "MZBE", 4) == 0);
        assert(u32(bytes, 8) == 640);
        assert(u32(bytes, 12) == 8);
        assert(u64(bytes, 16) == 0x4d5a);
        assert(u64(bytes, 24) == 6); // attempted
        assert(u64(bytes, 32) == 6); // reserved
        assert(u64(bytes, 40) == 6); // entered
        assert(u64(bytes, 48) == 6); // returned
        assert(u64(bytes, 56) == 0); // overflow
        assert(u64(bytes, 88) == 1); // producer_closed

        // Check record 0 (unlinkat0)
        std::size_t r0 = 128;
        assert(u32(bytes, r0) == 3);
        assert(u32(bytes, r0 + 4) == 0);
        assert(u64(bytes, r0 + 8) == 101);
        assert(u32(bytes, r0 + 56) == static_cast<std::uint32_t>(BoundaryEventKind::unlinkat0));
        assert(static_cast<std::int32_t>(u32(bytes, r0 + 64)) == -100);
        assert(std::strcmp(reinterpret_cast<const char*>(bytes.data() + r0 + 112), "/tmp/a.txt") == 0);

        // Check record 1 (renameat0)
        std::size_t r1 = 128 + 640;
        assert(u32(bytes, r1 + 56) == static_cast<std::uint32_t>(BoundaryEventKind::renameat0));
        assert(std::strcmp(reinterpret_cast<const char*>(bytes.data() + r1 + 112), "/tmp/old") == 0);
        assert(std::strcmp(reinterpret_cast<const char*>(bytes.data() + r1 + 368), "/tmp/new") == 0);

        // Check record 2 (net_connect0)
        std::size_t r2 = 128 + 2 * 640;
        assert(u32(bytes, r2 + 56) == static_cast<std::uint32_t>(BoundaryEventKind::net_connect0));
        assert(u32(bytes, r2 + 72) == 8080);
        assert(u32(bytes, r2 + 76) == 2); // AF_INET
        assert(u32(bytes, r2 + 80) == 4);
        assert(std::memcmp(bytes.data() + r2 + 96, ipv4, 4) == 0);
        assert(static_cast<std::int32_t>(u32(bytes, r2 + 60)) == -2);

        // Check record 3 (process_fork_and_exec)
        std::size_t r3 = 128 + 3 * 640;
        assert(u32(bytes, r3 + 56) == static_cast<std::uint32_t>(BoundaryEventKind::process_fork_and_exec));
        assert(u32(bytes, r3 + 68) == 0); // dirfd2 = not truncated
        assert(u32(bytes, r3 + 72) == 2); // arg1 = argc
        assert(u32(bytes, r3 + 92) == sizeof(args)); // path2_length
        assert(std::strcmp(reinterpret_cast<const char*>(bytes.data() + r3 + 112), "/bin/echo") == 0);
        assert(std::memcmp(bytes.data() + r3 + 368, args, sizeof(args)) == 0);
        assert(static_cast<std::int32_t>(u32(bytes, r3 + 60)) == 777);

        // Check record 4 (unix_domain_connect0)
        std::size_t r4 = 128 + 4 * 640;
        assert(u32(bytes, r4 + 56) == 11);
        assert(u32(bytes, r4 + 76) == 1); // AF_UNIX
        assert(u32(bytes, r4 + 80) == sizeof(uds_path) - 1);
        assert(std::strcmp(reinterpret_cast<const char*>(bytes.data() + r4 + 112), uds_path) == 0);

        // Check record 5 (unix_domain_bind0)
        std::size_t r5 = 128 + 5 * 640;
        assert(u32(bytes, r5 + 56) == 12);
        assert(u32(bytes, r5 + 76) == 1); // AF_UNIX
        assert(u32(bytes, r5 + 80) == 0);
        assert(u32(bytes, r5 + 88) == 0);

        // Refuse overwrite (RENAME_NOREPLACE / O_EXCL)
        assert(!recorder.write(out.string(), 0x4d5a, true));
    }

    // set_unix_addr and set_exec_arg_block edge cases
    {
        BoundaryEventRecorder recorder(2, fake_clock, fake_tid, fake_reader);
        auto* bridge = recorder.reserve_bridge();

        // Embedded NUL in AF_UNIX path -> input_failure
        auto bad_nul = recorder.init_input(bridge, BoundaryEventKind::unix_domain_connect0);
        const char with_nul[] = {'/', 'a', '\0', 'b'};
        recorder.set_unix_addr(bad_nul, with_nul, sizeof(with_nul));
        assert((bad_nul.failures & BoundaryEventRecorder::input_failure) != 0);
        assert(bad_nul.path1_length == 0);

        // Overflow (>= 256) in AF_UNIX path -> input_failure
        auto bad_len = recorder.init_input(bridge, BoundaryEventKind::unix_domain_bind0);
        std::string too_long(256, 'x');
        recorder.set_unix_addr(bad_len, too_long.c_str(), too_long.size());
        assert((bad_len.failures & BoundaryEventRecorder::input_failure) != 0);
        assert(bad_len.path1_length == 0);

        // Truncated arg_block (> 256) -> dirfd2 = 1, NO input_failure
        auto trunc_exec = recorder.init_input(bridge, BoundaryEventKind::process_fork_and_exec);
        std::string big_block(300, 'a');
        big_block[10] = '\0';
        recorder.set_exec_arg_block(trunc_exec, big_block.data(), big_block.size(), 5);
        assert(trunc_exec.failures == 0);
        assert(trunc_exec.arg1 == 5);
        assert(trunc_exec.path2_length == 256);
        assert(trunc_exec.dirfd2 == 1);
        assert(trunc_exec.path2[10] == '\0');

        // Negative argc clamps to 0
        auto neg_argc = recorder.init_input(bridge, BoundaryEventKind::process_fork_and_exec);
        recorder.set_exec_arg_block(neg_argc, nullptr, 0, -3);
        assert(neg_argc.failures == 0);
        assert(neg_argc.arg1 == 0);
        assert(neg_argc.path2_length == 0);
        assert(neg_argc.dirfd2 == 0);
    }

    // Overflow accounting
    {
        BoundaryEventRecorder recorder(2, fake_clock, fake_tid, fake_reader);
        auto* bridge = recorder.reserve_bridge();
        for (int i = 0; i < 4; ++i) {
            auto in = recorder.init_input(bridge, BoundaryEventKind::mkdir0);
            recorder.capture_path1(in, reinterpret_cast<std::uint64_t>("/tmp/dir"));
            mazewall::profiler::invoke_boundary_event(&recorder, in, static_cast<std::uint64_t>(i + 1), 1, true, []() {});
        }
        const auto out = temp_dir / "overflow.mzbe";
        assert(recorder.write(out.string(), 1, true));
        const auto bytes = read_all(out);
        assert(bytes.size() == 128 + 2 * 640);
        assert(u64(bytes, 24) == 4); // attempted
        assert(u64(bytes, 32) == 4); // reserved
        assert(u64(bytes, 40) == 2); // entered
        assert(u64(bytes, 56) == 2); // overflow
    }

    std::filesystem::remove_all(temp_dir);
    return 0;
}
