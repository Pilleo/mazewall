#ifndef MAZEWALL_STACK_SLOT_ABI_H
#define MAZEWALL_STACK_SLOT_ABI_H

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace mazewall::stack_slot {

inline constexpr uint32_t kBootstrapMagic = 0x4D575353u;  // "MWSS"
inline constexpr uint32_t kBootstrapVersion = 3u;
inline constexpr uint32_t kShmVersion = 4u;

inline constexpr uint32_t kMaxSlots = 4096u;
inline constexpr uint32_t kMaxFrames = 128u;
inline constexpr uint32_t kMaxDictEntries = 4096u;
inline constexpr uint32_t kMaxDictStringBytes = 1048576u;  // 1 MiB

// ABI v4 memfd sparse shared-memory capacities (16x dictionary entries & string pool).
inline constexpr uint32_t kShmPageSize = 4096u;
inline constexpr uint32_t kMaxSlotsV4 = 4096u;
inline constexpr uint32_t kMaxDictEntriesV4 = 65536u;
inline constexpr uint32_t kMaxDictStringBytesV4 = 16u * 1024u * 1024u;  // 16 MiB

// Slot flags (mw_stack_slot_v1::flags).
inline constexpr uint32_t MW_SLOT_FLAG_ACTIVE = 1u << 0;
inline constexpr uint32_t MW_SLOT_FLAG_VIRTUAL_THREAD = 1u << 1;
inline constexpr uint32_t MW_SLOT_FLAG_TRUNCATED = 1u << 2;
inline constexpr uint32_t MW_SLOT_FLAG_CAPTURE_FAILED = 1u << 3;
inline constexpr uint32_t MW_SLOT_FLAG_GENERATION_INVALID = 1u << 4;
inline constexpr uint32_t MW_SLOT_FLAG_DICT_OVERFLOW = 1u << 5;

// Binding kind identifiers (mw_stack_slot_v1::binding_kind).
enum BindingKind : uint32_t {
    MW_BINDING_UNKNOWN = 0u,
    MW_BINDING_OPEN0 = 1u,
    MW_BINDING_OPENAT0 = 2u,
    MW_BINDING_UNLINK0 = 3u,
    MW_BINDING_UNLINKAT0 = 4u,
    MW_BINDING_MKDIR0 = 5u,
    MW_BINDING_RMDIR0 = 6u,
    MW_BINDING_RENAME0 = 7u,
    MW_BINDING_RENAMEAT0 = 8u,
    MW_BINDING_CHMOD0 = 9u,
    MW_BINDING_CONNECT0 = 10u,
    MW_BINDING_BIND0 = 11u,
    MW_BINDING_FORK_AND_EXEC = 12u,
    MW_BINDING_FIS_OPEN0 = 13u,
    MW_BINDING_FOS_OPEN0 = 14u,
    MW_BINDING_RAF_OPEN0 = 15u,
    MW_BINDING_UNIX_DOMAIN_CONNECT0 = 16u,
    MW_BINDING_UNIX_DOMAIN_BIND0 = 17u,
    // Expanded JDK 25 control-plane bindings (ABI v4) — libnio.so:
    MW_BINDING_LINK0 = 18u,
    MW_BINDING_SYMLINK0 = 19u,
    MW_BINDING_CHOWN0 = 20u,
    MW_BINDING_LCHOWN0 = 21u,
    MW_BINDING_FCHOWN0 = 22u,
    MW_BINDING_FCHMOD0 = 23u,
    MW_BINDING_FCHMODAT0 = 24u,
    MW_BINDING_FUTIMENS0 = 25u,
    MW_BINDING_UTIMENSAT0 = 26u,
    MW_BINDING_TRUNCATE0 = 27u,
    MW_BINDING_NET_SOCKET0 = 28u,
    MW_BINDING_UNIX_DOMAIN_SOCKET0 = 29u,
    // Expanded JDK 25 control-plane bindings (ABI v4) — libjava.so:
    MW_BINDING_RAF_SET_LENGTH0 = 30u,
    MW_BINDING_UFS_CREATE_FILE_EXCLUSIVELY0 = 31u,
    MW_BINDING_UFS_DELETE0 = 32u,
    MW_BINDING_UFS_CREATE_DIRECTORY0 = 33u,
    MW_BINDING_UFS_RENAME0 = 34u,
    MW_BINDING_UFS_SET_PERMISSION0 = 35u,
    MW_BINDING_UFS_SET_LAST_MODIFIED_TIME0 = 36u,
    MW_BINDING_UFS_SET_READ_ONLY0 = 37u,
};

struct mw_stack_slot_frame_v1 {
    uint32_t method_entry_id;
    int32_t bci;
};

struct alignas(64) mw_stack_slot_v1 {
    std::atomic<uint64_t> seq;        // even = stable, odd = writing
    std::atomic<int32_t> tid;         // 0 = unused, >0 = Linux SYS_gettid
    uint32_t flags;                   // MW_SLOT_FLAG_*
    uint64_t invocation_id;
    uint64_t symbol_generation;
    uint64_t primary_operand;         // e.g. path pointer for open0/openat0, else 0
    uint32_t binding_kind;
    uint32_t depth;                   // 0..kMaxFrames
    mw_stack_slot_frame_v1 frames[kMaxFrames];
};

struct mw_stack_dict_entry_v1 {
    uint32_t owner_off;
    uint16_t owner_len;
    uint16_t flags;
    uint32_t name_off;
    uint16_t name_len;
    uint16_t desc_len;
    uint32_t desc_off;
    uint32_t reserved;
};

struct mw_stack_dict_v1 {
    std::atomic<uint32_t> entry_count;                 // 0..kMaxDictEntries
    std::atomic<uint32_t> string_bytes_used;           // 0..kMaxDictStringBytes
    std::atomic<uint32_t> slot_overflow_count;         // acquire_slot returned nullptr
    std::atomic<uint32_t> dict_entry_overflow_count;   // entry_count >= kMaxDictEntries
    std::atomic<uint32_t> dict_string_overflow_count;  // string pool exhausted
    std::atomic<uint32_t> truncated_frame_count;       // stack depth > kMaxFrames
    mw_stack_dict_entry_v1 entries[kMaxDictEntries];
    char strings[kMaxDictStringBytes];
};

struct alignas(64) mw_stack_tid_dir_v3 {
    std::atomic<uint32_t> high_water_slot;  // monotonic count of slots ever claimed [0..kMaxSlots]
    uint32_t reserved;                      // 0
    std::atomic<int32_t> tids[kMaxSlots];   // mirror of slots[i].tid: 0 = unused, -1 = claiming, >0 = Linux SYS_gettid
};

struct mw_stack_slot_bootstrap_v1 {
    uint32_t magic;          // kBootstrapMagic ("MWSS")
    uint32_t version;        // kBootstrapVersion (3)
    uint32_t pid;            // target JVM PID
    uint32_t max_slots;      // kMaxSlots (4096)
    uint64_t slots_addr;     // virtual address of mw_stack_slot_v1[max_slots]
    uint64_t dict_addr;      // virtual address of mw_stack_dict_v1
    uint32_t slot_stride;    // sizeof(mw_stack_slot_v1)
    uint32_t dict_bytes;     // sizeof(mw_stack_dict_v1)
    uint64_t generation;     // monotonically increasing generation at bootstrap write
    uint64_t tids_dir_addr;  // virtual address of mw_stack_tid_dir_v3
    uint64_t reserved;       // zero
};

// Lock-free atomic guarantees required for cross-process process_vm_readv reads.
static_assert(std::atomic<uint64_t>::is_always_lock_free, "atomic<uint64_t> must be lock-free");
static_assert(std::atomic<int32_t>::is_always_lock_free, "atomic<int32_t> must be lock-free");
static_assert(std::atomic<uint32_t>::is_always_lock_free, "atomic<uint32_t> must be lock-free");

// Exact layout checks: mw_stack_slot_frame_v1
static_assert(sizeof(mw_stack_slot_frame_v1) == 8, "mw_stack_slot_frame_v1 size");
static_assert(offsetof(mw_stack_slot_frame_v1, method_entry_id) == 0);
static_assert(offsetof(mw_stack_slot_frame_v1, bci) == 4);

// Exact layout checks: mw_stack_slot_v1
static_assert(alignof(mw_stack_slot_v1) == 64, "mw_stack_slot_v1 alignment");
static_assert(sizeof(mw_stack_slot_v1) == 1088, "mw_stack_slot_v1 size");
static_assert(offsetof(mw_stack_slot_v1, seq) == 0);
static_assert(offsetof(mw_stack_slot_v1, tid) == 8);
static_assert(offsetof(mw_stack_slot_v1, flags) == 12);
static_assert(offsetof(mw_stack_slot_v1, invocation_id) == 16);
static_assert(offsetof(mw_stack_slot_v1, symbol_generation) == 24);
static_assert(offsetof(mw_stack_slot_v1, primary_operand) == 32);
static_assert(offsetof(mw_stack_slot_v1, binding_kind) == 40);
static_assert(offsetof(mw_stack_slot_v1, depth) == 44);
static_assert(offsetof(mw_stack_slot_v1, frames) == 48);

// Exact layout checks: mw_stack_dict_entry_v1
static_assert(sizeof(mw_stack_dict_entry_v1) == 24, "mw_stack_dict_entry_v1 size");
static_assert(offsetof(mw_stack_dict_entry_v1, owner_off) == 0);
static_assert(offsetof(mw_stack_dict_entry_v1, owner_len) == 4);
static_assert(offsetof(mw_stack_dict_entry_v1, flags) == 6);
static_assert(offsetof(mw_stack_dict_entry_v1, name_off) == 8);
static_assert(offsetof(mw_stack_dict_entry_v1, name_len) == 12);
static_assert(offsetof(mw_stack_dict_entry_v1, desc_len) == 14);
static_assert(offsetof(mw_stack_dict_entry_v1, desc_off) == 16);
static_assert(offsetof(mw_stack_dict_entry_v1, reserved) == 20);

// Exact layout checks: mw_stack_dict_v1
static_assert(sizeof(mw_stack_dict_v1) == 1146904, "mw_stack_dict_v1 size");
static_assert(offsetof(mw_stack_dict_v1, entry_count) == 0);
static_assert(offsetof(mw_stack_dict_v1, string_bytes_used) == 4);
static_assert(offsetof(mw_stack_dict_v1, slot_overflow_count) == 8);
static_assert(offsetof(mw_stack_dict_v1, dict_entry_overflow_count) == 12);
static_assert(offsetof(mw_stack_dict_v1, dict_string_overflow_count) == 16);
static_assert(offsetof(mw_stack_dict_v1, truncated_frame_count) == 20);
static_assert(offsetof(mw_stack_dict_v1, entries) == 24);
static_assert(offsetof(mw_stack_dict_v1, strings) == 98328);

// Exact layout checks: mw_stack_tid_dir_v3
static_assert(alignof(mw_stack_tid_dir_v3) == 64, "mw_stack_tid_dir_v3 alignment");
static_assert(sizeof(mw_stack_tid_dir_v3) == 16448, "mw_stack_tid_dir_v3 size");
static_assert(offsetof(mw_stack_tid_dir_v3, high_water_slot) == 0);
static_assert(offsetof(mw_stack_tid_dir_v3, reserved) == 4);
static_assert(offsetof(mw_stack_tid_dir_v3, tids) == 8);

// Exact layout checks: mw_stack_slot_bootstrap_v1
static_assert(sizeof(mw_stack_slot_bootstrap_v1) == 64, "mw_stack_slot_bootstrap_v1 size");
static_assert(offsetof(mw_stack_slot_bootstrap_v1, magic) == 0);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, version) == 4);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, pid) == 8);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, max_slots) == 12);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, slots_addr) == 16);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, dict_addr) == 24);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, slot_stride) == 32);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, dict_bytes) == 36);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, generation) == 40);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, tids_dir_addr) == 48);
static_assert(offsetof(mw_stack_slot_bootstrap_v1, reserved) == 56);

// ABI v4 dictionary header (identical field offsets to mw_stack_dict_v1 header).
struct mw_stack_dict_header_v4 {
    std::atomic<uint32_t> entry_count;                 // 0..max_dict_entries
    std::atomic<uint32_t> string_bytes_used;           // 0..max_dict_string_bytes
    std::atomic<uint32_t> slot_overflow_count;         // acquire_slot returned nullptr
    std::atomic<uint32_t> dict_entry_overflow_count;   // entry_count >= max_dict_entries
    std::atomic<uint32_t> dict_string_overflow_count;  // string pool exhausted
    std::atomic<uint32_t> truncated_frame_count;       // stack depth > kMaxFrames
};

// ABI v4 sealed memfd header (Page 0).
// Bytes 0..63: immutable layout written by agent before publishing ready=1.
// Bytes 64..127: separate cacheline for tracee-written runtime fields.
struct alignas(64) mw_stack_shm_header_v4 {
    // Cacheline 0 (bytes 0..63): immutable layout
    uint32_t magic;                  // kBootstrapMagic ("MWSS")
    uint32_t version;                // kShmVersion (4)
    uint64_t total_bytes;            // exact page-aligned memfd size
    uint32_t max_slots;              // kMaxSlotsV4 (4096)
    uint32_t max_dict_entries;       // kMaxDictEntriesV4 (65536)
    uint32_t max_dict_string_bytes;  // kMaxDictStringBytesV4 (16 MiB)
    uint32_t tids_dir_off;           // page-aligned offset of mw_stack_tid_dir_v3
    uint32_t slots_off;              // page-aligned offset of mw_stack_slot_v1[max_slots]
    uint32_t dict_hdr_off;           // page-aligned offset of mw_stack_dict_header_v4
    uint32_t dict_entries_off;       // page-aligned offset of mw_stack_dict_entry_v1[max_dict_entries]
    uint32_t dict_strings_off;       // page-aligned offset of char[max_dict_string_bytes]
    uint32_t slot_stride;            // sizeof(mw_stack_slot_v1) (1088)
    uint32_t dict_entry_stride;      // sizeof(mw_stack_dict_entry_v1) (24)
    uint64_t reserved0;              // 0

    // Cacheline 1 (bytes 64..127): tracee-written runtime metadata
    uint32_t pid;                    // target JVM PID
    std::atomic<uint32_t> ready;     // 0 until VMInit completes header setup, then release-store 1
    uint64_t generation;             // symbol generation at VMInit
    uint8_t reserved1[48];           // 0
};

constexpr std::size_t align_up_shm_page(std::size_t n) noexcept {
    return (n + static_cast<std::size_t>(kShmPageSize - 1u)) & ~static_cast<std::size_t>(kShmPageSize - 1u);
}

inline constexpr std::size_t kShmTidsDirOffV4 = kShmPageSize;
inline constexpr std::size_t kShmSlotsOffV4 = kShmTidsDirOffV4 + align_up_shm_page(sizeof(mw_stack_tid_dir_v3));
inline constexpr std::size_t kShmDictHdrOffV4 = kShmSlotsOffV4 + align_up_shm_page(sizeof(mw_stack_slot_v1) * kMaxSlotsV4);
inline constexpr std::size_t kShmDictEntriesOffV4 = kShmDictHdrOffV4 + align_up_shm_page(sizeof(mw_stack_dict_header_v4));
inline constexpr std::size_t kShmDictStringsOffV4 =
    kShmDictEntriesOffV4 + align_up_shm_page(sizeof(mw_stack_dict_entry_v1) * kMaxDictEntriesV4);
inline constexpr std::size_t kShmTotalBytesV4 = kShmDictStringsOffV4 + align_up_shm_page(kMaxDictStringBytesV4);

// Exact layout checks: mw_stack_dict_header_v4
static_assert(sizeof(mw_stack_dict_header_v4) == 24, "mw_stack_dict_header_v4 size");
static_assert(offsetof(mw_stack_dict_header_v4, entry_count) == 0);
static_assert(offsetof(mw_stack_dict_header_v4, string_bytes_used) == 4);
static_assert(offsetof(mw_stack_dict_header_v4, slot_overflow_count) == 8);
static_assert(offsetof(mw_stack_dict_header_v4, dict_entry_overflow_count) == 12);
static_assert(offsetof(mw_stack_dict_header_v4, dict_string_overflow_count) == 16);
static_assert(offsetof(mw_stack_dict_header_v4, truncated_frame_count) == 20);

// Exact layout checks: mw_stack_shm_header_v4
static_assert(alignof(mw_stack_shm_header_v4) == 64, "mw_stack_shm_header_v4 alignment");
static_assert(sizeof(mw_stack_shm_header_v4) == 128, "mw_stack_shm_header_v4 size");
static_assert(offsetof(mw_stack_shm_header_v4, magic) == 0);
static_assert(offsetof(mw_stack_shm_header_v4, version) == 4);
static_assert(offsetof(mw_stack_shm_header_v4, total_bytes) == 8);
static_assert(offsetof(mw_stack_shm_header_v4, max_slots) == 16);
static_assert(offsetof(mw_stack_shm_header_v4, max_dict_entries) == 20);
static_assert(offsetof(mw_stack_shm_header_v4, max_dict_string_bytes) == 24);
static_assert(offsetof(mw_stack_shm_header_v4, tids_dir_off) == 28);
static_assert(offsetof(mw_stack_shm_header_v4, slots_off) == 32);
static_assert(offsetof(mw_stack_shm_header_v4, dict_hdr_off) == 36);
static_assert(offsetof(mw_stack_shm_header_v4, dict_entries_off) == 40);
static_assert(offsetof(mw_stack_shm_header_v4, dict_strings_off) == 44);
static_assert(offsetof(mw_stack_shm_header_v4, slot_stride) == 48);
static_assert(offsetof(mw_stack_shm_header_v4, dict_entry_stride) == 52);
static_assert(offsetof(mw_stack_shm_header_v4, reserved0) == 56);
static_assert(offsetof(mw_stack_shm_header_v4, pid) == 64);
static_assert(offsetof(mw_stack_shm_header_v4, ready) == 68);
static_assert(offsetof(mw_stack_shm_header_v4, generation) == 72);
static_assert(offsetof(mw_stack_shm_header_v4, reserved1) == 80);

// Exact ABI v4 region offsets (must match Kotlin ShmRegionLayout.V4).
static_assert(kShmTidsDirOffV4 == 4096u);
static_assert(kShmSlotsOffV4 == 24576u);
static_assert(kShmDictHdrOffV4 == 4481024u);
static_assert(kShmDictEntriesOffV4 == 4485120u);
static_assert(kShmDictStringsOffV4 == 6057984u);
static_assert(kShmTotalBytesV4 == 22835200u);

// Standard-layout sanity check for atomic structs (note: std::atomic is trivially destructible
// on GCC/libstdc++ for lock-free integer types, and we check size/offset explicitly above).
static_assert(sizeof(std::atomic<uint64_t>) == sizeof(uint64_t));
static_assert(sizeof(std::atomic<int32_t>) == sizeof(int32_t));
static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t));

}  // namespace mazewall::stack_slot

#endif  // MAZEWALL_STACK_SLOT_ABI_H
