#include "stack_slot_abi.h"
#include "stack_slot_table.hpp"

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace mazewall::stack_slot;

namespace {

void test_abi_layout() {
    assert(sizeof(mw_stack_slot_bootstrap_v1) == 64);
    assert(sizeof(mw_stack_slot_frame_v1) == 8);
    assert(sizeof(mw_stack_slot_v1) == 576);
    assert(alignof(mw_stack_slot_v1) == 64);
    assert(sizeof(mw_stack_dict_entry_v1) == 24);
    assert(sizeof(mw_stack_dict_v1) == 1146888);

    assert(kBootstrapMagic == 0x4D575353u);
    assert(kBootstrapVersion == 1u);
    assert(kMaxSlots == 256u);
    assert(kMaxFrames == 64u);
    assert(kMaxDictEntries == 4096u);
    assert(kMaxDictStringBytes == 1048576u);

    assert(MW_SLOT_FLAG_ACTIVE == (1u << 0));
    assert(MW_SLOT_FLAG_VIRTUAL_THREAD == (1u << 1));
    assert(MW_SLOT_FLAG_TRUNCATED == (1u << 2));
    assert(MW_SLOT_FLAG_CAPTURE_FAILED == (1u << 3));
    assert(MW_SLOT_FLAG_GENERATION_INVALID == (1u << 4));
}

void test_slot_acquire_publish_clear_release() {
    StackSlotTable table;
    assert(table.acquire_slot(0) == nullptr);
    assert(table.acquire_slot(-1) == nullptr);

    const int32_t tid = 4242;
    mw_stack_slot_v1* slot = table.acquire_slot(tid);
    assert(slot != nullptr);
    assert(slot->tid.load(std::memory_order_acquire) == tid);
    assert((slot->seq.load(std::memory_order_acquire) & 1u) == 0u);
    assert(slot->flags == 0u);
    assert(slot->depth == 0u);

    // Re-acquiring for the same tid returns the same slot.
    assert(table.acquire_slot(tid) == slot);

    mw_stack_slot_frame_v1 frames[2] = {
        {10u, 7},
        {20u, 15},
    };
    const uint64_t seq_before = slot->seq.load(std::memory_order_acquire);
    StackSlotTable::publish_slot(
        *slot,
        MW_SLOT_FLAG_ACTIVE,
        99u,
        table.current_symbol_generation(),
        MW_BINDING_OPENAT0,
        frames,
        2u);

    const uint64_t seq_after = slot->seq.load(std::memory_order_acquire);
    assert((seq_after & 1u) == 0u);
    assert(seq_after == seq_before + 2u);
    assert(slot->flags == MW_SLOT_FLAG_ACTIVE);
    assert(slot->invocation_id == 99u);
    assert(slot->binding_kind == MW_BINDING_OPENAT0);
    assert(slot->depth == 2u);
    assert(slot->frames[0].method_entry_id == 10u && slot->frames[0].bci == 7);
    assert(slot->frames[1].method_entry_id == 20u && slot->frames[1].bci == 15);

    // Truncate depth above kMaxFrames.
    std::vector<mw_stack_slot_frame_v1> big(kMaxFrames + 10u);
    for (size_t i = 0; i < big.size(); ++i) {
        big[i].method_entry_id = static_cast<uint32_t>(i + 1);
        big[i].bci = static_cast<int32_t>(i);
    }
    StackSlotTable::publish_slot(
        *slot,
        MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_TRUNCATED,
        100u,
        table.current_symbol_generation(),
        MW_BINDING_OPEN0,
        big.data(),
        static_cast<uint32_t>(big.size()));
    assert(slot->depth == kMaxFrames);
    assert(slot->frames[kMaxFrames - 1].method_entry_id == kMaxFrames);

    // RAII SlotScope clears ACTIVE and preserves errno.
    {
        StackSlotTable::SlotScope scope(slot);
        errno = EACCES;
    }
    assert(errno == EACCES);
    assert((slot->seq.load(std::memory_order_acquire) & 1u) == 0u);
    assert(slot->flags == 0u);
    assert(slot->depth == 0u);
    assert(slot->invocation_id == 0u);
    assert(slot->binding_kind == MW_BINDING_UNKNOWN);

    // Release clears tid to 0 and makes the slot reusable.
    StackSlotTable::publish_slot(*slot, MW_SLOT_FLAG_ACTIVE, 101u, 1u, MW_BINDING_CONNECT0, frames, 1u);
    table.release_slot(tid);
    assert(slot->tid.load(std::memory_order_acquire) == 0);
    assert(slot->flags == 0u);
    assert(slot->depth == 0u);
    assert(table.find_slot(tid) == nullptr);
}

void test_virtual_thread_flag() {
    StackSlotTable table;
    mw_stack_slot_v1* slot = table.acquire_slot(777);
    assert(slot != nullptr);

    StackSlotTable::publish_slot(
        *slot,
        MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_VIRTUAL_THREAD,
        55u,
        table.current_symbol_generation(),
        MW_BINDING_OPEN0,
        nullptr,
        0u);

    assert((slot->flags & MW_SLOT_FLAG_ACTIVE) != 0u);
    assert((slot->flags & MW_SLOT_FLAG_VIRTUAL_THREAD) != 0u);
    assert(slot->depth == 0u);
    assert((slot->seq.load(std::memory_order_acquire) & 1u) == 0u);
    table.release_slot(777);
}

void test_seqlock_concurrent_no_torn_reads() {
    StackSlotTable table;
    mw_stack_slot_v1* slot = table.acquire_slot(9001);
    assert(slot != nullptr);

    mw_stack_slot_frame_v1 frames_a[8]{};
    mw_stack_slot_frame_v1 frames_b[8]{};
    for (uint32_t i = 0; i < 8; ++i) {
        frames_a[i] = {100u + i, static_cast<int32_t>(i)};
        frames_b[i] = {200u + i, static_cast<int32_t>(100 + i)};
    }

    std::atomic<bool> done{false};
    std::atomic<uint64_t> stable_reads{0};
    std::atomic<uint64_t> retries{0};

    std::thread writer([&]() {
        for (uint64_t iter = 0; iter < 50000; ++iter) {
            if ((iter & 1u) == 0u) {
                StackSlotTable::publish_slot(*slot, MW_SLOT_FLAG_ACTIVE, 1u, 1u, MW_BINDING_OPEN0, frames_a, 8u);
            } else {
                StackSlotTable::publish_slot(*slot, MW_SLOT_FLAG_ACTIVE, 2u, 1u, MW_BINDING_CONNECT0, frames_b, 8u);
            }
        }
        done.store(true, std::memory_order_release);
    });

    std::thread reader([&]() {
        while (!done.load(std::memory_order_acquire)) {
            const uint64_t s1 = slot->seq.load(std::memory_order_acquire);
            if ((s1 & 1u) != 0u) {
                retries.fetch_add(1u, std::memory_order_relaxed);
                continue;
            }
            const uint64_t inv = slot->invocation_id;
            const uint32_t bk = slot->binding_kind;
            const uint32_t depth = slot->depth;
            mw_stack_slot_frame_v1 copy[8]{};
            if (depth == 8u) {
                std::memcpy(copy, slot->frames, sizeof(copy));
            }
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint64_t s2 = slot->seq.load(std::memory_order_relaxed);
            if (s1 != s2) {
                retries.fetch_add(1u, std::memory_order_relaxed);
                continue;
            }
            if (inv == 1u) {
                assert(bk == MW_BINDING_OPEN0);
                assert(depth == 8u);
                for (uint32_t i = 0; i < 8u; ++i) {
                    assert(copy[i].method_entry_id == 100u + i);
                    assert(copy[i].bci == static_cast<int32_t>(i));
                }
            } else if (inv == 2u) {
                assert(bk == MW_BINDING_CONNECT0);
                assert(depth == 8u);
                for (uint32_t i = 0; i < 8u; ++i) {
                    assert(copy[i].method_entry_id == 200u + i);
                    assert(copy[i].bci == static_cast<int32_t>(100 + i));
                }
            }
            stable_reads.fetch_add(1u, std::memory_order_relaxed);
        }
    });

    writer.join();
    reader.join();
    assert(stable_reads.load() > 0u);
    table.release_slot(9001);
}

void test_dictionary_dedup_and_bounds() {
    StackSlotTable table;
    auto id1 = table.intern_method("Lcom/example/Foo;", "bar", "()V");
    auto id2 = table.intern_method("Lcom/example/Foo;", "bar", "()V");
    auto id3 = table.intern_method("Lcom/example/Foo;", "baz", "(I)I");
    assert(id1.has_value());
    assert(id2.has_value());
    assert(id3.has_value());
    assert(*id1 == 0u);
    assert(*id2 == 0u);
    assert(*id3 == 1u);
    assert(table.dict()->entry_count.load(std::memory_order_acquire) == 2u);

    // Reject oversized single field (> UINT16_MAX).
    std::string huge(70000u, 'a');
    assert(!table.intern_method(huge, "m", "()V").has_value());

    // Fill dictionary to kMaxDictEntries and verify overflow returns nullopt.
    for (uint32_t i = 2u; i < kMaxDictEntries; ++i) {
        auto id = table.intern_method("LTest;", "m" + std::to_string(i), "()V");
        assert(id.has_value() && *id == i);
    }
    assert(table.dict()->entry_count.load(std::memory_order_acquire) == kMaxDictEntries);
    assert(!table.intern_method("LTest;", "overflow", "()V").has_value());

    // Verify string pool overflow returns nullopt.
    StackSlotTable str_table;
    std::string chunk(60000u, 'x');
    bool saw_overflow = false;
    for (uint32_t i = 0; i < 30u; ++i) {
        if (!str_table.intern_method(chunk, "m" + std::to_string(i), "()V").has_value()) {
            saw_overflow = true;
            break;
        }
    }
    assert(saw_overflow);
}

void test_bootstrap_path_and_atomic_write() {
    assert(!validate_bootstrap_path(""));
    assert(!validate_bootstrap_path("relative/path.bin"));
    assert(!validate_bootstrap_path("/tmp/../escape.bin"));
    assert(!validate_bootstrap_path("/tmp/dir/"));
    assert(!validate_bootstrap_path(std::string("/tmp/bad\npath", 13)));
    assert(validate_bootstrap_path("/tmp/mw-bootstrap.bin"));

    char dir_tmpl[] = "/tmp/mw-stack-slot-test-XXXXXX";
    char* dir = ::mkdtemp(dir_tmpl);
    assert(dir != nullptr);
    const std::string path = std::string(dir) + "/bootstrap.bin";

    StackSlotTable table;
    const mw_stack_slot_bootstrap_v1 expected = table.make_bootstrap(static_cast<uint32_t>(::getpid()));

    std::string err;
    assert(write_bootstrap_file(path, expected, &err));

    // Verify mode 0600 and exact 64-byte payload.
    struct stat st{};
    assert(::stat(path.c_str(), &st) == 0);
    assert((st.st_mode & 0777) == 0600);
    assert(st.st_size == static_cast<off_t>(sizeof(mw_stack_slot_bootstrap_v1)));

    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    mw_stack_slot_bootstrap_v1 actual{};
    const ssize_t n = ::read(fd, &actual, sizeof(actual));
    ::close(fd);
    assert(n == static_cast<ssize_t>(sizeof(actual)));
    assert(std::memcmp(&actual, &expected, sizeof(actual)) == 0);

    // Second write to same path must fail because of RENAME_NOREPLACE.
    std::string err2;
    assert(!write_bootstrap_file(path, expected, &err2));

    ::unlink(path.c_str());
    ::rmdir(dir);
}

}  // namespace

int main() {
    test_abi_layout();
    test_slot_acquire_publish_clear_release();
    test_virtual_thread_flag();
    test_seqlock_concurrent_no_torn_reads();
    test_dictionary_dedup_and_bounds();
    test_bootstrap_path_and_atomic_write();
    std::puts("stack_slot_table_test: PASS");
    return 0;
}
