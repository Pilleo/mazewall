#ifndef MAZEWALL_STACK_SLOT_TABLE_HPP
#define MAZEWALL_STACK_SLOT_TABLE_HPP

#include "stack_slot_abi.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_map>

namespace mazewall::stack_slot {

inline constexpr uint32_t kMaxNestingDepth = 16u;
inline constexpr std::size_t kSlotsMappingBytes = sizeof(mw_stack_slot_v1) * kMaxSlots;

enum class EnterAction : uint8_t {
    Capture = 0u,
    SkipSelfReentrant = 1u,
    DepthExceeded = 2u,
};

struct SlotSnapshot {
    uint64_t invocation_id{0u};
    uint64_t symbol_generation{0u};
    uint64_t primary_operand{0u};
    uint32_t flags{0u};
    uint32_t binding_kind{MW_BINDING_UNKNOWN};
    uint32_t depth{0u};
    mw_stack_slot_frame_v1 frames[kMaxFrames];
};

struct SlotNestingMeta {
    uint32_t nesting_depth{0u};
    bool in_enter_boundary{false};
};

[[nodiscard]] inline int32_t current_tid() noexcept {
    return static_cast<int32_t>(::syscall(SYS_gettid));
}

[[nodiscard]] inline bool validate_bootstrap_path(std::string_view path) noexcept {
    if (path.empty() || path.front() != '/' || path.back() == '/') {
        return false;
    }
    for (const char ch : path) {
        const auto u = static_cast<unsigned char>(ch);
        if (u < 0x20u || u == 0x7fu) {
            return false;
        }
    }
    // Reject any ".." path segment.
    std::size_t pos = 0;
    while (pos < path.size()) {
        const std::size_t next = path.find('/', pos);
        const std::size_t end = (next == std::string_view::npos) ? path.size() : next;
        const std::string_view seg = path.substr(pos, end - pos);
        if (seg == "..") {
            return false;
        }
        if (next == std::string_view::npos) {
            break;
        }
        pos = next + 1;
    }
    return true;
}

inline bool write_all_fd(int fd, const void* data, std::size_t len) noexcept {
    const auto* ptr = static_cast<const uint8_t*>(data);
    std::size_t written = 0;
    while (written < len) {
        const ssize_t n = ::write(fd, ptr + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        written += static_cast<std::size_t>(n);
    }
    return true;
}

// Writes bootstrap atomically using O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC (0600),
// fsync, and renameat2(..., RENAME_NOREPLACE) so existing files are never clobbered.
// Enforces that the parent directory is owned by geteuid() and not group/world writable.
[[nodiscard]] inline bool write_bootstrap_file(
    std::string_view path,
    const mw_stack_slot_bootstrap_v1& bootstrap,
    std::string* error_out = nullptr) noexcept {
    if (!validate_bootstrap_path(path)) {
        if (error_out) *error_out = "invalid bootstrap path";
        return false;
    }

    const std::size_t slash = path.rfind('/');
    if (slash == std::string_view::npos || slash + 1 >= path.size()) {
        if (error_out) *error_out = "bootstrap path missing filename";
        return false;
    }
    const std::string dir_path = (slash == 0) ? "/" : std::string(path.substr(0, slash));
    const std::string base_name(path.substr(slash + 1));

    const int dir_fd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        if (error_out) *error_out = "failed to open bootstrap parent directory: errno=" + std::to_string(errno);
        return false;
    }

    struct stat dir_st{};
    if (::fstat(dir_fd, &dir_st) != 0) {
        const int err = errno;
        ::close(dir_fd);
        if (error_out) *error_out = "failed to fstat bootstrap parent directory: errno=" + std::to_string(err);
        return false;
    }
    if (dir_st.st_uid != ::geteuid()) {
        ::close(dir_fd);
        if (error_out) *error_out = "bootstrap parent directory must be owned by effective uid";
        return false;
    }
    if ((dir_st.st_mode & 0022) != 0) {
        ::close(dir_fd);
        if (error_out) *error_out = "bootstrap parent directory must not be group/world writable";
        return false;
    }

    const std::string tmp_name =
        "." + base_name + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(current_tid());

    const int tmp_fd = ::openat(
        dir_fd,
        tmp_name.c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        static_cast<mode_t>(0600));
    if (tmp_fd < 0) {
        const int err = errno;
        ::close(dir_fd);
        if (error_out) *error_out = "failed to create temp bootstrap file: errno=" + std::to_string(err);
        return false;
    }

    const bool wrote = write_all_fd(tmp_fd, &bootstrap, sizeof(bootstrap));
    const int write_err = wrote ? 0 : errno;
    const bool synced = wrote && (::fsync(tmp_fd) == 0);
    const int sync_err = synced ? 0 : errno;
    const bool closed = (::close(tmp_fd) == 0);
    const int close_err = closed ? 0 : errno;

    if (!wrote || !synced || !closed) {
        ::unlinkat(dir_fd, tmp_name.c_str(), 0);
        ::close(dir_fd);
        if (error_out) {
            const int err = !wrote ? write_err : (!synced ? sync_err : close_err);
            *error_out = "failed to write/fsync temp bootstrap file: errno=" + std::to_string(err);
        }
        return false;
    }

    const long rc = ::syscall(
        SYS_renameat2,
        dir_fd,
        tmp_name.c_str(),
        dir_fd,
        base_name.c_str(),
        static_cast<unsigned int>(RENAME_NOREPLACE));
    if (rc != 0) {
        const int err = errno;
        ::unlinkat(dir_fd, tmp_name.c_str(), 0);
        ::close(dir_fd);
        if (error_out) *error_out = "renameat2(RENAME_NOREPLACE) failed: errno=" + std::to_string(err);
        return false;
    }

    (void)::fsync(dir_fd);
    ::close(dir_fd);
    return true;
}

class StackSlotTable final {
public:
    explicit StackSlotTable(mw_stack_tid_dir_v3* external_tids_dir = nullptr) noexcept
        : tids_dir_ptr_(external_tids_dir != nullptr ? external_tids_dir : &tids_dir_) {
        void* mapped = ::mmap(
            nullptr,
            kSlotsMappingBytes,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0);
        if (mapped == MAP_FAILED) {
            slots_ = nullptr;
        } else {
            // Keep anonymous pages demand-paged (zero RSS until claimed).
            slots_ = static_cast<mw_stack_slot_v1*>(mapped);
        }
        tids_dir_ptr_->high_water_slot.store(0u, std::memory_order_relaxed);
        tids_dir_ptr_->reserved = 0u;
        for (uint32_t i = 0; i < kMaxSlots; ++i) {
            tids_dir_ptr_->tids[i].store(0, std::memory_order_relaxed);
        }
        dict_.entry_count.store(0u, std::memory_order_relaxed);
        dict_.string_bytes_used.store(0u, std::memory_order_relaxed);
        dict_.slot_overflow_count.store(0u, std::memory_order_relaxed);
        dict_.dict_entry_overflow_count.store(0u, std::memory_order_relaxed);
        dict_.dict_string_overflow_count.store(0u, std::memory_order_relaxed);
        dict_.truncated_frame_count.store(0u, std::memory_order_relaxed);
    }

    ~StackSlotTable() noexcept {
        if (slots_ != nullptr) {
            ::munmap(slots_, kSlotsMappingBytes);
            slots_ = nullptr;
        }
    }

    StackSlotTable(const StackSlotTable&) = delete;
    StackSlotTable& operator=(const StackSlotTable&) = delete;

    [[nodiscard]] bool is_valid() const noexcept { return slots_ != nullptr; }
    [[nodiscard]] mw_stack_slot_v1* slots() noexcept { return slots_; }
    [[nodiscard]] const mw_stack_slot_v1* slots() const noexcept { return slots_; }
    [[nodiscard]] mw_stack_tid_dir_v3* tids_dir() noexcept { return tids_dir_ptr_; }
    [[nodiscard]] const mw_stack_tid_dir_v3* tids_dir() const noexcept { return tids_dir_ptr_; }
    [[nodiscard]] mw_stack_dict_v1* dict() noexcept { return &dict_; }
    [[nodiscard]] const mw_stack_dict_v1* dict() const noexcept { return &dict_; }

    [[nodiscard]] mw_stack_slot_v1* slot_at(uint32_t index) noexcept {
        if (slots_ == nullptr || index >= kMaxSlots) {
            return nullptr;
        }
        return &slots_[index];
    }

    [[nodiscard]] uint32_t index_of(const mw_stack_slot_v1* slot) const noexcept {
        if (slots_ == nullptr || slot == nullptr || slot < slots_ || slot >= slots_ + kMaxSlots) {
            return kMaxSlots;
        }
        return static_cast<uint32_t>(slot - slots_);
    }

    [[nodiscard]] uint64_t next_invocation_id() noexcept {
        return invocation_counter_.fetch_add(1u, std::memory_order_relaxed) + 1u;
    }

    [[nodiscard]] uint64_t current_symbol_generation() const noexcept {
        return symbol_generation_.load(std::memory_order_acquire);
    }

    uint64_t bump_symbol_generation() noexcept {
        return symbol_generation_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    }

    void invalidate_symbol_generation() noexcept {
        symbol_generation_invalidated_.store(true, std::memory_order_release);
    }

    [[nodiscard]] bool is_symbol_generation_invalidated() const noexcept {
        return symbol_generation_invalidated_.load(std::memory_order_acquire);
    }

    [[nodiscard]] uint64_t odd_seq_bailout_count() const noexcept {
        return odd_seq_bailouts_.load(std::memory_order_acquire);
    }

    void record_truncated_frame() noexcept {
        dict_.truncated_frame_count.fetch_add(1u, std::memory_order_relaxed);
    }

    [[nodiscard]] mw_stack_slot_bootstrap_v1 make_bootstrap(uint32_t pid) const noexcept {
        mw_stack_slot_bootstrap_v1 b{};
        b.magic = kBootstrapMagic;
        b.version = kBootstrapVersion;
        b.pid = pid;
        b.max_slots = kMaxSlots;
        b.slots_addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(slots_));
        b.dict_addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&dict_));
        b.slot_stride = static_cast<uint32_t>(sizeof(mw_stack_slot_v1));
        b.dict_bytes = static_cast<uint32_t>(sizeof(mw_stack_dict_v1));
        b.generation = current_symbol_generation();
        b.tids_dir_addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tids_dir_ptr_));
        b.reserved = 0u;
        return b;
    }

    [[nodiscard]] mw_stack_slot_v1* find_slot(int32_t tid, uint32_t hint = kMaxSlots) noexcept {
        if (slots_ == nullptr || tid <= 0) {
            return nullptr;
        }
        if (hint < kMaxSlots && tids_dir_ptr_->tids[hint].load(std::memory_order_acquire) == tid) {
            return &slots_[hint];
        }
        const uint32_t limit = std::min(tids_dir_ptr_->high_water_slot.load(std::memory_order_acquire), kMaxSlots);
        for (uint32_t i = 0; i < limit; ++i) {
            if (tids_dir_ptr_->tids[i].load(std::memory_order_acquire) == tid) {
                return &slots_[i];
            }
        }
        return nullptr;
    }

    [[nodiscard]] SlotNestingMeta* meta_for_slot(mw_stack_slot_v1* slot) noexcept {
        if (slots_ == nullptr || slot == nullptr || slot < slots_ || slot >= slots_ + kMaxSlots) {
            return nullptr;
        }
        return &slot_meta_[static_cast<std::size_t>(slot - slots_)];
    }

    static void snapshot_slot(const mw_stack_slot_v1& slot, SlotSnapshot& out) noexcept {
        out.flags = slot.flags;
        out.invocation_id = slot.invocation_id;
        out.symbol_generation = slot.symbol_generation;
        out.primary_operand = slot.primary_operand;
        out.binding_kind = slot.binding_kind;
        const uint32_t clamped_depth = (slot.depth > kMaxFrames) ? kMaxFrames : slot.depth;
        out.depth = clamped_depth;
        if (clamped_depth > 0u) {
            std::memcpy(
                out.frames,
                slot.frames,
                static_cast<std::size_t>(clamped_depth) * sizeof(mw_stack_slot_frame_v1));
        }
    }

    [[nodiscard]] mw_stack_slot_v1* acquire_slot(int32_t tid, uint32_t hint = kMaxSlots) noexcept {
        if (slots_ == nullptr || tid <= 0) {
            return nullptr;
        }
        // Return existing slot if this thread already owns one.
        if (mw_stack_slot_v1* existing = find_slot(tid, hint); existing != nullptr) {
            return existing;
        }
        // Claim an unused slot in the dense TID directory (0 -> -1 -> tid)
        // so unused pages in slots_[] are never faulted.
        for (uint32_t i = 0; i < kMaxSlots; ++i) {
            if (tids_dir_ptr_->tids[i].load(std::memory_order_relaxed) != 0) {
                continue;
            }
            int32_t expected = 0;
            if (tids_dir_ptr_->tids[i].compare_exchange_strong(
                    expected,
                    -1,
                    std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                slot_meta_[i] = {};
                clear_slot(slots_[i], &odd_seq_bailouts_);
                slots_[i].tid.store(tid, std::memory_order_release);
                const uint32_t target_hw = i + 1u;
                uint32_t hw = tids_dir_ptr_->high_water_slot.load(std::memory_order_relaxed);
                while (hw < target_hw &&
                       !tids_dir_ptr_->high_water_slot.compare_exchange_weak(
                           hw,
                           target_hw,
                           std::memory_order_acq_rel,
                           std::memory_order_relaxed)) {
                }
                tids_dir_ptr_->tids[i].store(tid, std::memory_order_release);
                return &slots_[i];
            }
        }
        dict_.slot_overflow_count.fetch_add(1u, std::memory_order_relaxed);
        return nullptr;
    }

    void release_slot(int32_t tid, uint32_t hint = kMaxSlots) noexcept {
        if (slots_ == nullptr || tid <= 0) {
            return;
        }
        if (mw_stack_slot_v1* slot = find_slot(tid, hint); slot != nullptr) {
            const uint32_t idx = index_of(slot);
            if (idx < kMaxSlots) {
                slot_meta_[idx] = {};
                clear_slot(*slot, &odd_seq_bailouts_);
                slot->tid.store(0, std::memory_order_release);
                tids_dir_ptr_->tids[idx].store(0, std::memory_order_release);
            }
        }
    }

    void clear_tids_dir() noexcept {
        const uint32_t limit = std::min(tids_dir_ptr_->high_water_slot.load(std::memory_order_acquire), kMaxSlots);
        tids_dir_ptr_->high_water_slot.store(0u, std::memory_order_release);
        for (uint32_t i = 0; i < limit; ++i) {
            tids_dir_ptr_->tids[i].store(0, std::memory_order_release);
        }
    }

    // Seqlock write protocol (C++20 / ARMv8 & signal-reentrancy safe):
    //   1. If seq is already odd (interrupted write), return early without advancing to even.
    //   2. Advance seq to odd (seq = s + 1).
    //   3. Emit acq_rel thread fence and signal fence so readers observe odd before payloads.
    //   4. Write metadata fields and frames[0..depth).
    //   5. Emit release signal fence and advance seq to even (seq = odd + 1) with release ordering.
    static void publish_slot(
        mw_stack_slot_v1& slot,
        uint32_t flags,
        uint64_t invocation_id,
        uint64_t symbol_generation,
        uint32_t binding_kind,
        const mw_stack_slot_frame_v1* frames,
        uint32_t depth,
        uint64_t primary_operand = 0u,
        std::atomic<uint64_t>* odd_seq_bailouts = nullptr) noexcept {
        const uint64_t s = slot.seq.load(std::memory_order_relaxed);
        if ((s & 1u) != 0u) {
            if (odd_seq_bailouts != nullptr) {
                odd_seq_bailouts->fetch_add(1u, std::memory_order_relaxed);
            }
            return;
        }
        const uint32_t clamped_depth = (depth > kMaxFrames) ? kMaxFrames : depth;
        const uint64_t odd = s + 1u;

        slot.seq.store(odd, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        std::atomic_signal_fence(std::memory_order_acq_rel);

        slot.flags = flags;
        slot.invocation_id = invocation_id;
        slot.symbol_generation = symbol_generation;
        slot.primary_operand = primary_operand;
        slot.binding_kind = binding_kind;
        slot.depth = clamped_depth;
        if (clamped_depth > 0u && frames != nullptr) {
            std::memcpy(
                slot.frames,
                frames,
                static_cast<std::size_t>(clamped_depth) * sizeof(mw_stack_slot_frame_v1));
        }

        std::atomic_signal_fence(std::memory_order_release);
        slot.seq.store(odd + 1u, std::memory_order_release);
    }

    static void clear_slot(
        mw_stack_slot_v1& slot,
        std::atomic<uint64_t>* odd_seq_bailouts = nullptr) noexcept {
        publish_slot(slot, 0u, 0u, 0u, MW_BINDING_UNKNOWN, nullptr, 0u, 0u, odd_seq_bailouts);
    }

    void publish_slot_tracked(
        mw_stack_slot_v1& slot,
        uint32_t flags,
        uint64_t invocation_id,
        uint64_t symbol_generation,
        uint32_t binding_kind,
        const mw_stack_slot_frame_v1* frames,
        uint32_t depth,
        uint64_t primary_operand = 0u) noexcept {
        publish_slot(
            slot,
            flags,
            invocation_id,
            symbol_generation,
            binding_kind,
            frames,
            depth,
            primary_operand,
            &odd_seq_bailouts_);
    }

    // Append-only dictionary interning under mutex.
    // Writes string bytes and entries[id] BEFORE advancing string_bytes_used and entry_count
    // with release ordering so lock-free cross-process readers never observe partial entries.
    [[nodiscard]] std::optional<uint32_t> intern_method(
        std::string_view owner,
        std::string_view name,
        std::string_view desc,
        uint16_t flags = 0u,
        bool* overflow_out = nullptr) noexcept {
        if (overflow_out != nullptr) {
            *overflow_out = false;
        }
        if (owner.size() > 0xFFFFu || name.size() > 0xFFFFu || desc.size() > 0xFFFFu) {
            return std::nullopt;
        }
        try {
            std::string key;
            key.reserve(owner.size() + name.size() + desc.size() + 5u);
            key.append(owner);
            key.push_back('\0');
            key.append(name);
            key.push_back('\0');
            key.append(desc);
            key.push_back('\0');
            key.push_back(static_cast<char>(flags & 0xFFu));
            key.push_back(static_cast<char>((flags >> 8u) & 0xFFu));

            std::lock_guard<std::mutex> lock(dict_mutex_);
            if (const auto it = dict_index_.find(key); it != dict_index_.end()) {
                return it->second;
            }

            const uint32_t id = dict_.entry_count.load(std::memory_order_relaxed);
            if (id >= kMaxDictEntries) {
                dict_.dict_entry_overflow_count.fetch_add(1u, std::memory_order_relaxed);
                if (overflow_out != nullptr) {
                    *overflow_out = true;
                }
                return std::nullopt;
            }

            const uint32_t used = dict_.string_bytes_used.load(std::memory_order_relaxed);
            const std::size_t needed = owner.size() + name.size() + desc.size();
            if (needed > kMaxDictStringBytes || used > (kMaxDictStringBytes - static_cast<uint32_t>(needed))) {
                dict_.dict_string_overflow_count.fetch_add(1u, std::memory_order_relaxed);
                if (overflow_out != nullptr) {
                    *overflow_out = true;
                }
                return std::nullopt;
            }

            const uint32_t owner_off = used;
            const uint32_t name_off = owner_off + static_cast<uint32_t>(owner.size());
            const uint32_t desc_off = name_off + static_cast<uint32_t>(name.size());
            const uint32_t new_end = desc_off + static_cast<uint32_t>(desc.size());

            if (!owner.empty()) {
                std::memcpy(dict_.strings + owner_off, owner.data(), owner.size());
            }
            if (!name.empty()) {
                std::memcpy(dict_.strings + name_off, name.data(), name.size());
            }
            if (!desc.empty()) {
                std::memcpy(dict_.strings + desc_off, desc.data(), desc.size());
            }

            mw_stack_dict_entry_v1 entry{};
            entry.owner_off = owner_off;
            entry.owner_len = static_cast<uint16_t>(owner.size());
            entry.flags = flags;
            entry.name_off = name_off;
            entry.name_len = static_cast<uint16_t>(name.size());
            entry.desc_len = static_cast<uint16_t>(desc.size());
            entry.desc_off = desc_off;
            entry.reserved = 0u;
            dict_.entries[id] = entry;

            // Publish string extent first, then entry_count with release semantics.
            dict_.string_bytes_used.store(new_end, std::memory_order_release);
            dict_.entry_count.store(id + 1u, std::memory_order_release);

            dict_index_.emplace(std::move(key), id);
            return id;
        } catch (...) {
            return std::nullopt;
        }
    }

    // RAII guard for SlotNestingMeta::in_enter_boundary (resets to false on every return path).
    class InBoundaryGuard final {
    public:
        explicit InBoundaryGuard(SlotNestingMeta* meta) noexcept : meta_(meta) {
            if (meta_ != nullptr) {
                meta_->in_enter_boundary = true;
            }
        }
        ~InBoundaryGuard() noexcept {
            if (meta_ != nullptr) {
                meta_->in_enter_boundary = false;
            }
        }

        InBoundaryGuard(const InBoundaryGuard&) = delete;
        InBoundaryGuard& operator=(const InBoundaryGuard&) = delete;
        InBoundaryGuard(InBoundaryGuard&&) = delete;
        InBoundaryGuard& operator=(InBoundaryGuard&&) = delete;

    private:
        SlotNestingMeta* meta_;
    };

    // RAII scope guard supporting nested reentrant save/restore (zero heap/TLS allocs)
    // as well as legacy 1-arg clear-only mode. Preserves caller errno on all paths.
    class SlotScope final {
    public:
        SlotScope() noexcept = default;

        explicit SlotScope(mw_stack_slot_v1* slot) noexcept
            : slot_(slot), simple_mode_(true) {}

        SlotScope(
            StackSlotTable* table,
            mw_stack_slot_v1* slot,
            const std::atomic<bool>* shutting_down) noexcept
            : table_(table), slot_(slot), shutting_down_(shutting_down) {}

        ~SlotScope() noexcept { exit(); }

        SlotScope(const SlotScope&) = delete;
        SlotScope& operator=(const SlotScope&) = delete;
        SlotScope(SlotScope&&) = delete;
        SlotScope& operator=(SlotScope&&) = delete;

        void bind(
            StackSlotTable* table,
            mw_stack_slot_v1* slot,
            const std::atomic<bool>* shutting_down) noexcept {
            if (slot_ != nullptr || entered_) {
                exit();
            }
            table_ = table;
            slot_ = slot;
            shutting_down_ = shutting_down;
            simple_mode_ = false;
            has_saved_ = false;
            entered_ = false;
        }

        [[nodiscard]] EnterAction enter() noexcept {
            if (table_ == nullptr || slot_ == nullptr || simple_mode_ || entered_) {
                return EnterAction::SkipSelfReentrant;
            }
            SlotNestingMeta* meta = table_->meta_for_slot(slot_);
            if (meta == nullptr || meta->in_enter_boundary) {
                return EnterAction::SkipSelfReentrant;
            }

            const int saved_errno = errno;
            InBoundaryGuard guard(meta);

            if (meta->nesting_depth > 0u) {
                if ((slot_->flags & MW_SLOT_FLAG_ACTIVE) != 0u) {
                    snapshot_slot(*slot_, saved_);
                    has_saved_ = true;
                }
                clear_slot(*slot_, &table_->odd_seq_bailouts_);
            }

            const bool exceeded = (meta->nesting_depth >= kMaxNestingDepth);
            ++meta->nesting_depth;
            entered_ = true;

            errno = saved_errno;
            return exceeded ? EnterAction::DepthExceeded : EnterAction::Capture;
        }

        void exit() noexcept {
            if (slot_ == nullptr) {
                return;
            }
            const int saved_errno = errno;
            if (simple_mode_) {
                clear_slot(*slot_);
                slot_ = nullptr;
                simple_mode_ = false;
                errno = saved_errno;
                return;
            }
            if (!entered_) {
                slot_ = nullptr;
                table_ = nullptr;
                shutting_down_ = nullptr;
                errno = saved_errno;
                return;
            }

            SlotNestingMeta* meta = (table_ != nullptr) ? table_->meta_for_slot(slot_) : nullptr;
            if (meta != nullptr && meta->nesting_depth > 0u) {
                --meta->nesting_depth;
            }

            if (has_saved_) {
                if (shutting_down_ != nullptr && shutting_down_->load(std::memory_order_acquire)) {
                    clear_slot(*slot_, (table_ != nullptr) ? &table_->odd_seq_bailouts_ : nullptr);
                } else {
                    const uint64_t current_gen =
                        (table_ != nullptr) ? table_->current_symbol_generation() : saved_.symbol_generation;
                    uint32_t restored_flags = saved_.flags;
                    if ((restored_flags & MW_SLOT_FLAG_VIRTUAL_THREAD) == 0u &&
                        saved_.depth > 0u &&
                        (current_gen != saved_.symbol_generation ||
                         (table_ != nullptr && table_->is_symbol_generation_invalidated()))) {
                        restored_flags |= MW_SLOT_FLAG_GENERATION_INVALID;
                    }
                    publish_slot(
                        *slot_,
                        restored_flags,
                        saved_.invocation_id,
                        saved_.symbol_generation,
                        saved_.binding_kind,
                        saved_.frames,
                        saved_.depth,
                        saved_.primary_operand,
                        (table_ != nullptr) ? &table_->odd_seq_bailouts_ : nullptr);
                }
            } else if (meta == nullptr || meta->nesting_depth == 0u) {
                clear_slot(*slot_, (table_ != nullptr) ? &table_->odd_seq_bailouts_ : nullptr);
            }

            has_saved_ = false;
            entered_ = false;
            slot_ = nullptr;
            table_ = nullptr;
            shutting_down_ = nullptr;
            errno = saved_errno;
        }

        void clear() noexcept { exit(); }

    private:
        StackSlotTable* table_{nullptr};
        mw_stack_slot_v1* slot_{nullptr};
        const std::atomic<bool>* shutting_down_{nullptr};
        bool has_saved_{false};
        bool entered_{false};
        bool simple_mode_{false};
        SlotSnapshot saved_;
    };

private:
    mw_stack_slot_v1* slots_{nullptr};
    alignas(64) mw_stack_tid_dir_v3 tids_dir_{};
    mw_stack_tid_dir_v3* tids_dir_ptr_{&tids_dir_};
    // Process-private sidecar outside slots_[] (invisible to process_vm_readv).
    SlotNestingMeta slot_meta_[kMaxSlots]{};
    mw_stack_dict_v1 dict_{};
    std::atomic<uint64_t> invocation_counter_{0u};
    std::atomic<uint64_t> symbol_generation_{1u};
    std::atomic<bool> symbol_generation_invalidated_{false};
    std::atomic<uint64_t> odd_seq_bailouts_{0u};
    std::mutex dict_mutex_;
    std::unordered_map<std::string, uint32_t> dict_index_;
};

}  // namespace mazewall::stack_slot

#endif  // MAZEWALL_STACK_SLOT_TABLE_HPP
