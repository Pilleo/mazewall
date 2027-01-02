#include "stack_slot_abi.h"
#include "stack_slot_table.hpp"

#include <atomic>
#include <cassert>
#include <cerrno>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace mazewall::stack_slot;

namespace {

void test_abi_layout() {
    assert(sizeof(mw_stack_slot_bootstrap_v1) == 64);
    assert(offsetof(mw_stack_slot_bootstrap_v1, tids_dir_addr) == 48);
    assert(offsetof(mw_stack_slot_bootstrap_v1, reserved) == 56);
    assert(alignof(mw_stack_tid_dir_v3) == 64);
    assert(sizeof(mw_stack_tid_dir_v3) == 16448);
    assert(offsetof(mw_stack_tid_dir_v3, high_water_slot) == 0);
    assert(offsetof(mw_stack_tid_dir_v3, reserved) == 4);
    assert(offsetof(mw_stack_tid_dir_v3, tids) == 8);
    assert(sizeof(mw_stack_slot_frame_v1) == 8);
    assert(sizeof(mw_stack_slot_v1) == 1088);
    assert(alignof(mw_stack_slot_v1) == 64);
    assert(sizeof(mw_stack_dict_entry_v1) == 24);
    assert(sizeof(mw_stack_dict_v1) == 1146904);

    assert(offsetof(mw_stack_slot_v1, seq) == 0);
    assert(offsetof(mw_stack_slot_v1, tid) == 8);
    assert(offsetof(mw_stack_slot_v1, flags) == 12);
    assert(offsetof(mw_stack_slot_v1, invocation_id) == 16);
    assert(offsetof(mw_stack_slot_v1, symbol_generation) == 24);
    assert(offsetof(mw_stack_slot_v1, primary_operand) == 32);
    assert(offsetof(mw_stack_slot_v1, binding_kind) == 40);
    assert(offsetof(mw_stack_slot_v1, depth) == 44);
    assert(offsetof(mw_stack_slot_v1, frames) == 48);

    assert(offsetof(mw_stack_dict_v1, entry_count) == 0);
    assert(offsetof(mw_stack_dict_v1, string_bytes_used) == 4);
    assert(offsetof(mw_stack_dict_v1, slot_overflow_count) == 8);
    assert(offsetof(mw_stack_dict_v1, dict_entry_overflow_count) == 12);
    assert(offsetof(mw_stack_dict_v1, dict_string_overflow_count) == 16);
    assert(offsetof(mw_stack_dict_v1, truncated_frame_count) == 20);
    assert(offsetof(mw_stack_dict_v1, entries) == 24);
    assert(offsetof(mw_stack_dict_v1, strings) == 98328);

    assert(kBootstrapMagic == 0x4D575353u);
    assert(kBootstrapVersion == 3u);
    assert(kMaxSlots == 4096u);
    assert(kMaxFrames == 128u);
    assert(kMaxDictEntries == 4096u);
    assert(kMaxDictStringBytes == 1048576u);

    assert(MW_SLOT_FLAG_ACTIVE == (1u << 0));
    assert(MW_SLOT_FLAG_VIRTUAL_THREAD == (1u << 1));
    assert(MW_SLOT_FLAG_TRUNCATED == (1u << 2));
    assert(MW_SLOT_FLAG_CAPTURE_FAILED == (1u << 3));
    assert(MW_SLOT_FLAG_GENERATION_INVALID == (1u << 4));
    assert(MW_SLOT_FLAG_DICT_OVERFLOW == (1u << 5));

    assert(MW_BINDING_FIS_OPEN0 == 13u);
    assert(MW_BINDING_FOS_OPEN0 == 14u);
    assert(MW_BINDING_RAF_OPEN0 == 15u);
    assert(MW_BINDING_UNIX_DOMAIN_CONNECT0 == 16u);
    assert(MW_BINDING_UNIX_DOMAIN_BIND0 == 17u);
}

void test_slot_acquire_publish_clear_release() {
    StackSlotTable table;
    assert(table.is_valid());
    assert(table.tids_dir()->high_water_slot.load(std::memory_order_acquire) == 0u);
    const mw_stack_slot_bootstrap_v1 boot = table.make_bootstrap(12345u);
    assert(boot.version == 3u);
    assert(boot.max_slots == 4096u);
    assert(boot.tids_dir_addr != 0u);
    assert(boot.tids_dir_addr == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(table.tids_dir())));
    assert(boot.reserved == 0u);
    assert(table.acquire_slot(0) == nullptr);
    assert(table.acquire_slot(-1) == nullptr);
    assert(table.dict()->slot_overflow_count.load(std::memory_order_acquire) == 0u);

    const int32_t tid = 4242;
    mw_stack_slot_v1* slot = table.acquire_slot(tid);
    assert(slot != nullptr);
    assert(slot->tid.load(std::memory_order_acquire) == tid);
    assert(table.tids_dir()->tids[0].load(std::memory_order_acquire) == tid);
    assert(table.tids_dir()->high_water_slot.load(std::memory_order_acquire) == 1u);
    assert((slot->seq.load(std::memory_order_acquire) & 1u) == 0u);
    assert(slot->flags == 0u);
    assert(slot->primary_operand == 0u);
    assert(slot->depth == 0u);

    // Re-acquiring for the same tid returns the same slot.
    assert(table.acquire_slot(tid) == slot);
    assert(table.index_of(slot) < kMaxSlots);
    assert(table.find_slot(tid, table.index_of(slot)) == slot);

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
        2u,
        0xCAFEBABE12345678ULL);

    const uint64_t seq_after = slot->seq.load(std::memory_order_acquire);
    assert((seq_after & 1u) == 0u);
    assert(seq_after == seq_before + 2u);
    assert(slot->flags == MW_SLOT_FLAG_ACTIVE);
    assert(slot->invocation_id == 99u);
    assert(slot->primary_operand == 0xCAFEBABE12345678ULL);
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
    assert(slot->primary_operand == 0u);

    table.record_truncated_frame();
    assert(table.dict()->truncated_frame_count.load(std::memory_order_acquire) == 1u);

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
    assert(slot->primary_operand == 0u);
    assert(slot->binding_kind == MW_BINDING_UNKNOWN);

    // Release clears tid to 0 in both slot and dense dir, and makes slot 0 reusable
    // without advancing high_water_slot.
    StackSlotTable::publish_slot(*slot, MW_SLOT_FLAG_ACTIVE, 101u, 1u, MW_BINDING_CONNECT0, frames, 1u);
    table.release_slot(tid);
    assert(slot->tid.load(std::memory_order_acquire) == 0);
    assert(table.tids_dir()->tids[0].load(std::memory_order_acquire) == 0);
    assert(table.tids_dir()->high_water_slot.load(std::memory_order_acquire) == 1u);
    assert(slot->flags == 0u);
    assert(slot->depth == 0u);
    assert(table.find_slot(tid) == nullptr);

    mw_stack_slot_v1* second = table.acquire_slot(4243);
    assert(second == slot);
    assert(table.index_of(second) == 0u);
    assert(table.tids_dir()->tids[0].load(std::memory_order_acquire) == 4243);
    assert(table.tids_dir()->high_water_slot.load(std::memory_order_acquire) == 1u);
    mw_stack_slot_v1* third = table.acquire_slot(4244);
    assert(third != nullptr && table.index_of(third) == 1u);
    assert(table.tids_dir()->high_water_slot.load(std::memory_order_acquire) == 2u);
    table.release_slot(4243);
    table.release_slot(4244);
}

void test_concurrent_over_256_threads_dense_tid_dir() {
    constexpr uint32_t kThreadCount = 300u;
    StackSlotTable table;
    assert(table.is_valid());

    std::mutex mu;
    std::condition_variable cv_all_arrived;
    std::condition_variable cv_release;
    uint32_t arrived = 0u;
    bool go_release = false;

    std::vector<std::thread> threads;
    threads.reserve(kThreadCount);
    for (uint32_t i = 0; i < kThreadCount; ++i) {
        threads.emplace_back([&, i]() {
            const int32_t tid = static_cast<int32_t>(10000u + i);
            mw_stack_slot_v1* slot = table.acquire_slot(tid);
            assert(slot != nullptr);
            const uint32_t idx = table.index_of(slot);
            assert(idx < kMaxSlots);
            assert(table.tids_dir()->tids[idx].load(std::memory_order_acquire) == tid);

            const mw_stack_slot_frame_v1 frames[1] = {{1000u + i, static_cast<int32_t>(i)}};
            StackSlotTable::publish_slot(
                *slot, MW_SLOT_FLAG_ACTIVE, i + 1u, 1u, MW_BINDING_OPEN0, frames, 1u, 0xABC000ULL + i);

            {
                std::unique_lock<std::mutex> lock(mu);
                ++arrived;
                if (arrived == kThreadCount) {
                    cv_all_arrived.notify_one();
                }
                cv_release.wait(lock, [&]() { return go_release; });
            }

            assert(table.find_slot(tid, idx) == slot);
            assert(table.tids_dir()->tids[idx].load(std::memory_order_acquire) == tid);
            assert(slot->depth == 1u);
            assert(slot->frames[0].method_entry_id == 1000u + i);
            table.release_slot(tid, idx);
            assert(table.tids_dir()->tids[idx].load(std::memory_order_acquire) == 0);
        });
    }

    {
        std::unique_lock<std::mutex> lock(mu);
        cv_all_arrived.wait(lock, [&]() { return arrived == kThreadCount; });
        assert(table.tids_dir()->high_water_slot.load(std::memory_order_acquire) >= kThreadCount);
        assert(table.dict()->slot_overflow_count.load(std::memory_order_acquire) == 0u);
        uint32_t active_in_dir = 0u;
        const uint32_t hw = table.tids_dir()->high_water_slot.load(std::memory_order_acquire);
        for (uint32_t i = 0; i < hw; ++i) {
            if (table.tids_dir()->tids[i].load(std::memory_order_acquire) > 0) {
                ++active_in_dir;
            }
        }
        assert(active_in_dir == kThreadCount);
        go_release = true;
        cv_release.notify_all();
    }

    for (auto& t : threads) {
        t.join();
    }
    assert(table.dict()->slot_overflow_count.load(std::memory_order_acquire) == 0u);
}

void test_slot_overflow_counter() {
    StackSlotTable table;
    for (uint32_t i = 0; i < kMaxSlots; ++i) {
        assert(table.acquire_slot(static_cast<int32_t>(i + 1u)) != nullptr);
    }
    assert(table.dict()->slot_overflow_count.load(std::memory_order_acquire) == 0u);
    assert(table.acquire_slot(static_cast<int32_t>(kMaxSlots + 1u)) == nullptr);
    assert(table.dict()->slot_overflow_count.load(std::memory_order_acquire) == 1u);
    assert(table.acquire_slot(static_cast<int32_t>(kMaxSlots + 2u)) == nullptr);
    assert(table.dict()->slot_overflow_count.load(std::memory_order_acquire) == 2u);
}

void test_odd_seq_reentrancy_refusal() {
    StackSlotTable table;
    mw_stack_slot_v1* slot = table.acquire_slot(3333);
    assert(slot != nullptr);

    const mw_stack_slot_frame_v1 frames[1] = {{7u, 11}};
    StackSlotTable::publish_slot(*slot, MW_SLOT_FLAG_ACTIVE, 55u, 1u, MW_BINDING_OPEN0, frames, 1u, 0x1111ULL);
    assert((slot->seq.load(std::memory_order_acquire) & 1u) == 0u);

    // Simulate an interrupted write leaving seq odd.
    const uint64_t odd_seq = slot->seq.load(std::memory_order_acquire) + 1u;
    slot->seq.store(odd_seq, std::memory_order_release);

    // publish_slot must refuse to overwrite or flip odd seq back to even and increment bailout counter.
    assert(table.odd_seq_bailout_count() == 0u);
    table.publish_slot_tracked(*slot, 0u, 999u, 2u, MW_BINDING_CONNECT0, nullptr, 0u, 0x2222ULL);
    assert(table.odd_seq_bailout_count() == 1u);
    assert(slot->seq.load(std::memory_order_acquire) == odd_seq);
    assert(slot->flags == MW_SLOT_FLAG_ACTIVE);
    assert(slot->invocation_id == 55u);
    assert(slot->binding_kind == MW_BINDING_OPEN0);
    assert(slot->primary_operand == 0x1111ULL);
    assert(slot->depth == 1u);

    // Restore even seq before releasing.
    slot->seq.store(odd_seq + 1u, std::memory_order_release);
    table.release_slot(3333);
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
                StackSlotTable::publish_slot(*slot, MW_SLOT_FLAG_ACTIVE, 1u, 1u, MW_BINDING_OPEN0, frames_a, 8u, 0xAAAULL);
            } else {
                StackSlotTable::publish_slot(*slot, MW_SLOT_FLAG_ACTIVE, 2u, 1u, MW_BINDING_CONNECT0, frames_b, 8u, 0xBBBULL);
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
            const uint64_t operand = slot->primary_operand;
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
                assert(operand == 0xAAAULL);
                assert(depth == 8u);
                for (uint32_t i = 0; i < 8u; ++i) {
                    assert(copy[i].method_entry_id == 100u + i);
                    assert(copy[i].bci == static_cast<int32_t>(i));
                }
            } else if (inv == 2u) {
                assert(bk == MW_BINDING_CONNECT0);
                assert(operand == 0xBBBULL);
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
    bool overflow = true;
    auto id1 = table.intern_method("Lcom/example/Foo;", "bar", "()V", 0u, &overflow);
    assert(!overflow);
    auto id2 = table.intern_method("Lcom/example/Foo;", "bar", "()V", 0u, &overflow);
    assert(!overflow);
    auto id3 = table.intern_method("Lcom/example/Foo;", "baz", "(I)I", 0u, &overflow);
    assert(!overflow);
    assert(id1.has_value());
    assert(id2.has_value());
    assert(id3.has_value());
    assert(*id1 == 0u);
    assert(*id2 == 0u);
    assert(*id3 == 1u);
    assert(table.dict()->entry_count.load(std::memory_order_acquire) == 2u);

    // Reject oversized single field (> UINT16_MAX) without marking overflow.
    std::string huge(70000u, 'a');
    assert(!table.intern_method(huge, "m", "()V", 0u, &overflow).has_value());
    assert(!overflow);
    assert(table.dict()->dict_entry_overflow_count.load(std::memory_order_acquire) == 0u);
    assert(table.dict()->dict_string_overflow_count.load(std::memory_order_acquire) == 0u);

    // Fill dictionary to kMaxDictEntries and verify overflow returns nullopt + increments counter.
    for (uint32_t i = 2u; i < kMaxDictEntries; ++i) {
        auto id = table.intern_method("LTest;", "m" + std::to_string(i), "()V");
        assert(id.has_value() && *id == i);
    }
    assert(table.dict()->entry_count.load(std::memory_order_acquire) == kMaxDictEntries);
    assert(!table.intern_method("LTest;", "overflow", "()V", 0u, &overflow).has_value());
    assert(overflow);
    assert(table.dict()->dict_entry_overflow_count.load(std::memory_order_acquire) == 1u);

    // Verify repeated owner/desc strings are interned once via substring pool.
    StackSlotTable intern_table;
    std::string shared_owner(60000u, 'o');
    for (uint32_t i = 0; i < 30u; ++i) {
        auto id = intern_table.intern_method(shared_owner, "m" + std::to_string(i), "()V");
        assert(id.has_value());
    }
    assert(intern_table.dict()->string_bytes_used.load(std::memory_order_acquire) < 65536u);
    assert(intern_table.dict()->entries[0].owner_off == intern_table.dict()->entries[29].owner_off);
    assert(intern_table.dict()->entries[0].desc_off == intern_table.dict()->entries[29].desc_off);

    // Verify string pool overflow returns nullopt + increments counter with unique strings.
    StackSlotTable str_table;
    std::string chunk(60000u, 'x');
    bool saw_overflow = false;
    for (uint32_t i = 0; i < 30u; ++i) {
        bool str_ov = false;
        std::string unique_owner = std::to_string(i) + "_" + chunk;
        if (!str_table.intern_method(unique_owner, "m" + std::to_string(i), "()V", 0u, &str_ov).has_value()) {
            assert(str_ov);
            saw_overflow = true;
            break;
        }
    }
    assert(saw_overflow);
    assert(str_table.dict()->dict_string_overflow_count.load(std::memory_order_acquire) == 1u);
}

void test_abi4_memfd_large_dict_and_interning() {
    const int fd = static_cast<int>(::syscall(SYS_memfd_create, "mw-abi4-test", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    assert(fd >= 0);
    assert(::ftruncate(fd, static_cast<off_t>(kShmTotalBytesV4)) == 0);
    const int required_seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    assert(::fcntl(fd, F_ADD_SEALS, required_seals) == 0);
    assert((::fcntl(fd, F_GET_SEALS) & required_seals) == required_seals);

    void* mapping = ::mmap(nullptr, kShmTotalBytesV4, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd);
    assert(mapping != MAP_FAILED);

    auto* base = static_cast<uint8_t*>(mapping);
    ExternalShmBacking backing{};
    backing.tids_dir = reinterpret_cast<mw_stack_tid_dir_v3*>(base + kShmTidsDirOffV4);
    backing.slots = reinterpret_cast<mw_stack_slot_v1*>(base + kShmSlotsOffV4);
    backing.dict_hdr = reinterpret_cast<mw_stack_dict_header_v4*>(base + kShmDictHdrOffV4);
    backing.dict_entries = reinterpret_cast<mw_stack_dict_entry_v1*>(base + kShmDictEntriesOffV4);
    backing.dict_strings = reinterpret_cast<char*>(base + kShmDictStringsOffV4);
    backing.max_slots = kMaxSlotsV4;
    backing.max_dict_entries = kMaxDictEntriesV4;
    backing.max_dict_string_bytes = kMaxDictStringBytesV4;

    {
        StackSlotTable table(backing);
        assert(table.is_valid());
        assert(table.max_dict_entries() == 65536u);
        assert(table.max_dict_string_bytes() == 16u * 1024u * 1024u);

        // Insert > 5,000 entries and > 1 MiB of unique string bytes without overflow.
        const std::string pad(256u, 'a');
        for (uint32_t i = 0; i < 5200u; ++i) {
            bool ov = false;
            std::string owner = "Lpkg/C" + std::to_string(i) + "_" + pad + ";";
            auto id = table.intern_method(owner, "m" + std::to_string(i), "()V", 0u, &ov);
            assert(id.has_value() && *id == i);
            assert(!ov);
        }
        assert(backing.dict_hdr->entry_count.load(std::memory_order_acquire) == 5200u);
        assert(backing.dict_hdr->string_bytes_used.load(std::memory_order_acquire) > kMaxDictStringBytes);
        assert(backing.dict_hdr->dict_entry_overflow_count.load(std::memory_order_acquire) == 0u);
        assert(backing.dict_hdr->dict_string_overflow_count.load(std::memory_order_acquire) == 0u);
    }

    ::munmap(mapping, kShmTotalBytesV4);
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
    assert(::chmod(dir, 0700) == 0);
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

    // Group/world-writable parent directory must be rejected.
    assert(::chmod(dir, 0770) == 0);
    std::string err3;
    const std::string path2 = std::string(dir) + "/bootstrap2.bin";
    assert(!write_bootstrap_file(path2, expected, &err3));

    ::unlink(path.c_str());
    ::rmdir(dir);
}

void test_nested_slot_scope_save_restore_2_and_3_levels() {
    StackSlotTable table;
    std::atomic<bool> shutting_down{false};
    mw_stack_slot_v1* slot = table.acquire_slot(5001);
    assert(slot != nullptr);
    SlotNestingMeta* meta = table.meta_for_slot(slot);
    assert(meta != nullptr);
    assert(meta->nesting_depth == 0u);
    assert(!meta->in_enter_boundary);
    assert(table.meta_for_slot(nullptr) == nullptr);

    const mw_stack_slot_frame_v1 outer_frames[2] = {{10u, 1}, {11u, 2}};
    const mw_stack_slot_frame_v1 mid_frames[2] = {{20u, 3}, {21u, 4}};
    const mw_stack_slot_frame_v1 inner_frames[1] = {{30u, 5}};
    const uint64_t gen = table.current_symbol_generation();

    {
        StackSlotTable::SlotScope outer(&table, slot, &shutting_down);
        errno = ENOENT;
        assert(outer.enter() == EnterAction::Capture);
        assert(errno == ENOENT);
        assert(meta->nesting_depth == 1u);
        assert(!meta->in_enter_boundary);

        StackSlotTable::publish_slot(
            *slot, MW_SLOT_FLAG_ACTIVE, 1001u, gen, MW_BINDING_OPEN0, outer_frames, 2u, 0x1001ULL);
        const uint64_t seq_outer = slot->seq.load(std::memory_order_acquire);
        assert((seq_outer & 1u) == 0u);

        {
            StackSlotTable::SlotScope mid(&table, slot, &shutting_down);
            assert(mid.enter() == EnterAction::Capture);
            // Admission clear happened immediately on nested entry.
            const uint64_t seq_mid_clear = slot->seq.load(std::memory_order_acquire);
            assert((seq_mid_clear & 1u) == 0u);
            assert(seq_mid_clear > seq_outer);
            assert(slot->flags == 0u);
            assert(slot->depth == 0u);
            assert(slot->primary_operand == 0u);
            assert(meta->nesting_depth == 2u);

            StackSlotTable::publish_slot(
                *slot, MW_SLOT_FLAG_ACTIVE, 1002u, gen, MW_BINDING_OPENAT0, mid_frames, 2u, 0x1002ULL);
            const uint64_t seq_mid = slot->seq.load(std::memory_order_acquire);
            assert(seq_mid > seq_mid_clear);

            {
                StackSlotTable::SlotScope inner(&table, slot, &shutting_down);
                assert(inner.enter() == EnterAction::Capture);
                const uint64_t seq_inner_clear = slot->seq.load(std::memory_order_acquire);
                assert((seq_inner_clear & 1u) == 0u);
                assert(seq_inner_clear > seq_mid);
                assert(slot->flags == 0u);
                assert(slot->depth == 0u);
                assert(meta->nesting_depth == 3u);

                StackSlotTable::publish_slot(
                    *slot, MW_SLOT_FLAG_ACTIVE, 1003u, gen, MW_BINDING_CONNECT0, inner_frames, 1u, 0x1003ULL);
                const uint64_t seq_inner = slot->seq.load(std::memory_order_acquire);
                assert(seq_inner > seq_inner_clear);
                errno = EPERM;
            }
            assert(errno == EPERM);
            // Middle slot restored with monotonic seq bump and primary_operand preserved.
            const uint64_t seq_mid_restored = slot->seq.load(std::memory_order_acquire);
            assert((seq_mid_restored & 1u) == 0u);
            assert(seq_mid_restored > seq_mid);
            assert(meta->nesting_depth == 2u);
            assert(slot->flags == MW_SLOT_FLAG_ACTIVE);
            assert(slot->invocation_id == 1002u);
            assert(slot->primary_operand == 0x1002ULL);
            assert(slot->binding_kind == MW_BINDING_OPENAT0);
            assert(slot->depth == 2u);
            assert(slot->frames[0].method_entry_id == 20u && slot->frames[0].bci == 3);
            assert(slot->frames[1].method_entry_id == 21u && slot->frames[1].bci == 4);
        }

        // Outer slot restored with monotonic seq bump and primary_operand preserved.
        const uint64_t seq_outer_restored = slot->seq.load(std::memory_order_acquire);
        assert((seq_outer_restored & 1u) == 0u);
        assert(meta->nesting_depth == 1u);
        assert(slot->flags == MW_SLOT_FLAG_ACTIVE);
        assert(slot->invocation_id == 1001u);
        assert(slot->primary_operand == 0x1001ULL);
        assert(slot->binding_kind == MW_BINDING_OPEN0);
        assert(slot->depth == 2u);
        assert(slot->frames[0].method_entry_id == 10u && slot->frames[0].bci == 1);
        assert(slot->frames[1].method_entry_id == 11u && slot->frames[1].bci == 2);
    }

    // Outermost exit clears slot completely.
    assert(meta->nesting_depth == 0u);
    assert((slot->seq.load(std::memory_order_acquire) & 1u) == 0u);
    assert(slot->flags == 0u);
    assert(slot->depth == 0u);
    assert(slot->invocation_id == 0u);
    assert(slot->primary_operand == 0u);
    table.release_slot(5001);
}

void test_nested_generation_bump_and_invalidation_latch_and_shutdown() {
    // 1. Symbol generation bump sets MW_SLOT_FLAG_GENERATION_INVALID on restore.
    {
        StackSlotTable table;
        std::atomic<bool> shutting_down{false};
        mw_stack_slot_v1* slot = table.acquire_slot(5002);
        assert(slot != nullptr);
        const mw_stack_slot_frame_v1 outer_frames[1] = {{42u, 9}};
        const uint64_t gen0 = table.current_symbol_generation();

        {
            StackSlotTable::SlotScope outer(&table, slot, &shutting_down);
            assert(outer.enter() == EnterAction::Capture);
            StackSlotTable::publish_slot(
                *slot, MW_SLOT_FLAG_ACTIVE, 2001u, gen0, MW_BINDING_OPEN0, outer_frames, 1u);

            {
                StackSlotTable::SlotScope inner(&table, slot, &shutting_down);
                assert(inner.enter() == EnterAction::Capture);
                (void)table.bump_symbol_generation();
            }

            assert((slot->flags & MW_SLOT_FLAG_ACTIVE) != 0u);
            assert((slot->flags & MW_SLOT_FLAG_GENERATION_INVALID) != 0u);
            assert(slot->symbol_generation == gen0);
            assert(slot->invocation_id == 2001u);
            assert(slot->depth == 1u);
            assert(slot->frames[0].method_entry_id == 42u);
        }
        assert(slot->flags == 0u);
        table.release_slot(5002);
    }

    // 2. Fail-closed invalidate_symbol_generation() latch sets MW_SLOT_FLAG_GENERATION_INVALID even without bump.
    {
        StackSlotTable table;
        assert(!table.is_symbol_generation_invalidated());
        std::atomic<bool> shutting_down{false};
        mw_stack_slot_v1* slot = table.acquire_slot(5007);
        assert(slot != nullptr);
        const mw_stack_slot_frame_v1 outer_frames[1] = {{43u, 1}};
        const uint64_t gen0 = table.current_symbol_generation();

        {
            StackSlotTable::SlotScope outer(&table, slot, &shutting_down);
            assert(outer.enter() == EnterAction::Capture);
            StackSlotTable::publish_slot(
                *slot, MW_SLOT_FLAG_ACTIVE, 2007u, gen0, MW_BINDING_OPEN0, outer_frames, 1u);

            {
                StackSlotTable::SlotScope inner(&table, slot, &shutting_down);
                assert(inner.enter() == EnterAction::Capture);
                table.invalidate_symbol_generation();
                assert(table.is_symbol_generation_invalidated());
            }

            assert((slot->flags & MW_SLOT_FLAG_ACTIVE) != 0u);
            assert((slot->flags & MW_SLOT_FLAG_GENERATION_INVALID) != 0u);
        }
        assert(table.is_symbol_generation_invalidated());
        table.release_slot(5007);
    }

    // 3. Virtual thread outer slot does NOT get MW_SLOT_FLAG_GENERATION_INVALID on restore.
    {
        StackSlotTable table;
        std::atomic<bool> shutting_down{false};
        mw_stack_slot_v1* slot = table.acquire_slot(5003);
        assert(slot != nullptr);
        const uint64_t gen0 = table.current_symbol_generation();

        {
            StackSlotTable::SlotScope outer(&table, slot, &shutting_down);
            assert(outer.enter() == EnterAction::Capture);
            StackSlotTable::publish_slot(
                *slot,
                MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_VIRTUAL_THREAD,
                2002u,
                gen0,
                MW_BINDING_OPEN0,
                nullptr,
                0u);

            {
                StackSlotTable::SlotScope inner(&table, slot, &shutting_down);
                assert(inner.enter() == EnterAction::Capture);
                (void)table.bump_symbol_generation();
                table.invalidate_symbol_generation();
            }

            assert((slot->flags & MW_SLOT_FLAG_VIRTUAL_THREAD) != 0u);
            assert((slot->flags & MW_SLOT_FLAG_GENERATION_INVALID) == 0u);
            assert(slot->depth == 0u);
        }
        table.release_slot(5003);
    }

    // 4. shutting_down == true clears instead of restoring.
    {
        StackSlotTable table;
        std::atomic<bool> shutting_down{false};
        mw_stack_slot_v1* slot = table.acquire_slot(5004);
        assert(slot != nullptr);
        const mw_stack_slot_frame_v1 outer_frames[1] = {{77u, 3}};

        {
            StackSlotTable::SlotScope outer(&table, slot, &shutting_down);
            assert(outer.enter() == EnterAction::Capture);
            StackSlotTable::publish_slot(
                *slot, MW_SLOT_FLAG_ACTIVE, 3001u, 1u, MW_BINDING_OPEN0, outer_frames, 1u);

            {
                StackSlotTable::SlotScope inner(&table, slot, &shutting_down);
                assert(inner.enter() == EnterAction::Capture);
                shutting_down.store(true, std::memory_order_release);
            }

            assert(slot->flags == 0u);
            assert(slot->depth == 0u);
            assert(slot->invocation_id == 0u);
        }
        table.release_slot(5004);
    }

    // 5. in_enter_boundary == true skips self-reentrant entry without mutating depth or slot.
    {
        StackSlotTable table;
        std::atomic<bool> shutting_down{false};
        mw_stack_slot_v1* slot = table.acquire_slot(5005);
        assert(slot != nullptr);
        SlotNestingMeta* meta = table.meta_for_slot(slot);
        assert(meta != nullptr);
        const mw_stack_slot_frame_v1 outer_frames[1] = {{88u, 4}};

        {
            StackSlotTable::SlotScope outer(&table, slot, &shutting_down);
            assert(outer.enter() == EnterAction::Capture);
            StackSlotTable::publish_slot(
                *slot, MW_SLOT_FLAG_ACTIVE, 4001u, 1u, MW_BINDING_OPEN0, outer_frames, 1u);

            {
                StackSlotTable::InBoundaryGuard guard(meta);
                assert(meta->in_enter_boundary);
                StackSlotTable::SlotScope self_reentrant(&table, slot, &shutting_down);
                assert(self_reentrant.enter() == EnterAction::SkipSelfReentrant);
                assert(meta->nesting_depth == 1u);
                assert(slot->invocation_id == 4001u);
            }
            assert(!meta->in_enter_boundary);
            assert(slot->invocation_id == 4001u);
        }
        assert(meta->nesting_depth == 0u);
        table.release_slot(5005);
    }
}

void test_nesting_depth_cap_still_restores_outer_slot() {
    StackSlotTable table;
    std::atomic<bool> shutting_down{false};
    mw_stack_slot_v1* slot = table.acquire_slot(5006);
    assert(slot != nullptr);
    SlotNestingMeta* meta = table.meta_for_slot(slot);
    assert(meta != nullptr);

    const mw_stack_slot_frame_v1 outer_frames[1] = {{900u, 12}};
    const uint64_t gen = table.current_symbol_generation();

    std::vector<std::unique_ptr<StackSlotTable::SlotScope>> scopes;
    scopes.reserve(kMaxNestingDepth + 1u);
    for (uint32_t i = 0; i < kMaxNestingDepth; ++i) {
        auto s = std::make_unique<StackSlotTable::SlotScope>(&table, slot, &shutting_down);
        assert(s->enter() == EnterAction::Capture);
        StackSlotTable::publish_slot(
            *slot, MW_SLOT_FLAG_ACTIVE, 5000u + i, gen, MW_BINDING_OPEN0, outer_frames, 1u, 0x5000ULL + i);
        scopes.push_back(std::move(s));
    }
    assert(meta->nesting_depth == kMaxNestingDepth);

    {
        StackSlotTable::SlotScope overflow(&table, slot, &shutting_down);
        assert(overflow.enter() == EnterAction::DepthExceeded);
        assert(meta->nesting_depth == kMaxNestingDepth + 1u);
        StackSlotTable::publish_slot(
            *slot,
            MW_SLOT_FLAG_ACTIVE | MW_SLOT_FLAG_CAPTURE_FAILED,
            9999u,
            gen,
            MW_BINDING_OPEN0,
            nullptr,
            0u);
    }

    // Previous outer slot (level kMaxNestingDepth - 1) must be restored cleanly.
    assert(meta->nesting_depth == kMaxNestingDepth);
    assert(slot->flags == MW_SLOT_FLAG_ACTIVE);
    assert(slot->invocation_id == 5000u + kMaxNestingDepth - 1u);
    assert(slot->primary_operand == 0x5000ULL + kMaxNestingDepth - 1u);
    assert(slot->depth == 1u);
    assert(slot->frames[0].method_entry_id == 900u && slot->frames[0].bci == 12);

    while (!scopes.empty()) {
        scopes.pop_back();
    }
    assert(meta->nesting_depth == 0u);
    assert(slot->flags == 0u);
    table.release_slot(5006);
}

static bool check_elf_dynsym(const std::string& so_path, const std::vector<std::string_view>& expected) {
    std::ifstream in(so_path, std::ios::binary);
    if (!in) return false;
    const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (bytes.size() < sizeof(Elf64_Ehdr)) return false;
    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, bytes.data(), sizeof(ehdr));
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) return false;
    if (ehdr.e_shoff > bytes.size() ||
        ehdr.e_shentsize < sizeof(Elf64_Shdr) ||
        ehdr.e_shnum > (bytes.size() - ehdr.e_shoff) / ehdr.e_shentsize) {
        return false;
    }
    std::vector<bool> matched(expected.size(), false);
    for (Elf64_Half i = 0; i < ehdr.e_shnum; ++i) {
        Elf64_Shdr sh{};
        std::memcpy(&sh, bytes.data() + ehdr.e_shoff + static_cast<std::size_t>(i) * ehdr.e_shentsize, sizeof(sh));
        if (sh.sh_type != SHT_DYNSYM || sh.sh_entsize < sizeof(Elf64_Sym) || sh.sh_link >= ehdr.e_shnum) continue;
        Elf64_Shdr strsh{};
        std::memcpy(&strsh, bytes.data() + ehdr.e_shoff + static_cast<std::size_t>(sh.sh_link) * ehdr.e_shentsize, sizeof(strsh));
        if (sh.sh_offset > bytes.size() || sh.sh_size > bytes.size() - sh.sh_offset) return false;
        if (strsh.sh_offset > bytes.size() || strsh.sh_size > bytes.size() - strsh.sh_offset) return false;
        const std::size_t count = sh.sh_size / sh.sh_entsize;
        for (std::size_t s = 0; s < count; ++s) {
            Elf64_Sym sym{};
            std::memcpy(&sym, bytes.data() + sh.sh_offset + s * sh.sh_entsize, sizeof(sym));
            if (sym.st_shndx == SHN_UNDEF || ELF64_ST_TYPE(sym.st_info) != STT_FUNC || sym.st_name >= strsh.sh_size) continue;
            const char* name = bytes.data() + strsh.sh_offset + sym.st_name;
            const std::string_view sv(name, ::strnlen(name, strsh.sh_size - sym.st_name));
            for (std::size_t idx = 0; idx < expected.size(); ++idx) {
                const auto want = expected[idx];
                if (sv == want) {
                    matched[idx] = true;
                } else if (sv.size() >= want.size() + 2 && sv.substr(0, want.size()) == want && sv.substr(want.size(), 2) == "__") {
                    std::cerr << "unexpected overloaded JNI symbol: " << sv << "\n";
                    return false;
                }
            }
        }
    }
    for (std::size_t idx = 0; idx < expected.size(); ++idx) {
        if (!matched[idx]) {
            std::cerr << "missing dynsym symbol in " << so_path << ": " << expected[idx] << "\n";
            return false;
        }
    }
    return true;
}

void test_jdk_dynsym_symbols(const std::string& jdk_lib_dir) {
    const std::vector<std::string_view> libjava_syms{
        "Java_java_lang_ProcessImpl_forkAndExec",
        "Java_java_io_FileInputStream_open0",
        "Java_java_io_FileOutputStream_open0",
        "Java_java_io_RandomAccessFile_open0",
        "Java_java_io_RandomAccessFile_setLength0",
        "Java_java_io_UnixFileSystem_createFileExclusively0",
        "Java_java_io_UnixFileSystem_delete0",
        "Java_java_io_UnixFileSystem_createDirectory0",
        "Java_java_io_UnixFileSystem_rename0",
        "Java_java_io_UnixFileSystem_setPermission0",
        "Java_java_io_UnixFileSystem_setLastModifiedTime0",
        "Java_java_io_UnixFileSystem_setReadOnly0",
    };
    const std::vector<std::string_view> libnio_syms{
        "Java_sun_nio_fs_UnixNativeDispatcher_open0",
        "Java_sun_nio_fs_UnixNativeDispatcher_openat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_unlink0",
        "Java_sun_nio_fs_UnixNativeDispatcher_unlinkat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_mkdir0",
        "Java_sun_nio_fs_UnixNativeDispatcher_rmdir0",
        "Java_sun_nio_fs_UnixNativeDispatcher_rename0",
        "Java_sun_nio_fs_UnixNativeDispatcher_renameat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_chmod0",
        "Java_sun_nio_fs_UnixNativeDispatcher_link0",
        "Java_sun_nio_fs_UnixNativeDispatcher_symlink0",
        "Java_sun_nio_fs_UnixNativeDispatcher_chown0",
        "Java_sun_nio_fs_UnixNativeDispatcher_lchown0",
        "Java_sun_nio_fs_UnixNativeDispatcher_fchown0",
        "Java_sun_nio_fs_UnixNativeDispatcher_fchmod0",
        "Java_sun_nio_fs_UnixNativeDispatcher_fchmodat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_futimens0",
        "Java_sun_nio_fs_UnixNativeDispatcher_utimensat0",
        "Java_sun_nio_ch_UnixFileDispatcherImpl_truncate0",
        "Java_sun_nio_ch_Net_connect0",
        "Java_sun_nio_ch_Net_bind0",
        "Java_sun_nio_ch_Net_socket0",
        "Java_sun_nio_ch_UnixDomainSockets_connect0",
        "Java_sun_nio_ch_UnixDomainSockets_bind0",
        "Java_sun_nio_ch_UnixDomainSockets_socket0",
    };
    assert(check_elf_dynsym(jdk_lib_dir + "/libjava.so", libjava_syms));
    assert(check_elf_dynsym(jdk_lib_dir + "/libnio.so", libnio_syms));
}

}  // namespace

int main(int argc, char** argv) {
    test_abi_layout();
    test_slot_acquire_publish_clear_release();
    test_concurrent_over_256_threads_dense_tid_dir();
    test_slot_overflow_counter();
    test_odd_seq_reentrancy_refusal();
    test_virtual_thread_flag();
    test_seqlock_concurrent_no_torn_reads();
    test_dictionary_dedup_and_bounds();
    test_abi4_memfd_large_dict_and_interning();
    test_bootstrap_path_and_atomic_write();
    test_nested_slot_scope_save_restore_2_and_3_levels();
    test_nested_generation_bump_and_invalidation_latch_and_shutdown();
    test_nesting_depth_cap_still_restores_outer_slot();
    if (argc == 3 && std::string_view(argv[1]) == "--jdk-lib-dir") {
        test_jdk_dynsym_symbols(argv[2]);
    }
    std::puts("stack_slot_table_test: PASS");
    return 0;
}
