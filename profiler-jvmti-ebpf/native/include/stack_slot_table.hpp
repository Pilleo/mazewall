#ifndef MAZEWALL_STACK_SLOT_TABLE_HPP
#define MAZEWALL_STACK_SLOT_TABLE_HPP

#include "stack_slot_abi.h"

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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unordered_map>

namespace mazewall::stack_slot {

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
    StackSlotTable() noexcept {
        for (uint32_t i = 0; i < kMaxSlots; ++i) {
            slots_[i].seq.store(0u, std::memory_order_relaxed);
            slots_[i].tid.store(0, std::memory_order_relaxed);
            slots_[i].flags = 0u;
            slots_[i].invocation_id = 0u;
            slots_[i].symbol_generation = 0u;
            slots_[i].binding_kind = MW_BINDING_UNKNOWN;
            slots_[i].depth = 0u;
        }
        dict_.entry_count.store(0u, std::memory_order_relaxed);
        dict_.string_bytes_used.store(0u, std::memory_order_relaxed);
    }

    StackSlotTable(const StackSlotTable&) = delete;
    StackSlotTable& operator=(const StackSlotTable&) = delete;

    [[nodiscard]] mw_stack_slot_v1* slots() noexcept { return slots_; }
    [[nodiscard]] const mw_stack_slot_v1* slots() const noexcept { return slots_; }
    [[nodiscard]] mw_stack_dict_v1* dict() noexcept { return &dict_; }
    [[nodiscard]] const mw_stack_dict_v1* dict() const noexcept { return &dict_; }

    [[nodiscard]] uint64_t next_invocation_id() noexcept {
        return invocation_counter_.fetch_add(1u, std::memory_order_relaxed) + 1u;
    }

    [[nodiscard]] uint64_t current_symbol_generation() const noexcept {
        return symbol_generation_.load(std::memory_order_acquire);
    }

    uint64_t bump_symbol_generation() noexcept {
        return symbol_generation_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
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
        b.reserved[0] = 0u;
        b.reserved[1] = 0u;
        return b;
    }

    [[nodiscard]] mw_stack_slot_v1* find_slot(int32_t tid) noexcept {
        if (tid <= 0) {
            return nullptr;
        }
        for (uint32_t i = 0; i < kMaxSlots; ++i) {
            if (slots_[i].tid.load(std::memory_order_acquire) == tid) {
                return &slots_[i];
            }
        }
        return nullptr;
    }

    [[nodiscard]] mw_stack_slot_v1* acquire_slot(int32_t tid) noexcept {
        if (tid <= 0) {
            return nullptr;
        }
        // Return existing slot if this thread already owns one.
        if (mw_stack_slot_v1* existing = find_slot(tid); existing != nullptr) {
            return existing;
        }
        // Claim an unused slot (tid == 0 -> tid).
        for (uint32_t i = 0; i < kMaxSlots; ++i) {
            int32_t expected = 0;
            if (slots_[i].tid.compare_exchange_strong(
                    expected,
                    tid,
                    std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                clear_slot(slots_[i]);
                return &slots_[i];
            }
        }
        return nullptr;
    }

    void release_slot(int32_t tid) noexcept {
        if (tid <= 0) {
            return;
        }
        if (mw_stack_slot_v1* slot = find_slot(tid); slot != nullptr) {
            clear_slot(*slot);
            slot->tid.store(0, std::memory_order_release);
        }
    }

    // Seqlock write protocol:
    //   1. Advance seq to odd (seq = s + 1)
    //   2. Release fence so readers on weakly ordered CPUs (aarch64) observe odd before payloads
    //   3. Write metadata fields and frames[0..depth)
    //   4. Advance seq to even (seq = odd + 1) with release ordering
    static void publish_slot(
        mw_stack_slot_v1& slot,
        uint32_t flags,
        uint64_t invocation_id,
        uint64_t symbol_generation,
        uint32_t binding_kind,
        const mw_stack_slot_frame_v1* frames,
        uint32_t depth) noexcept {
        const uint32_t clamped_depth = (depth > kMaxFrames) ? kMaxFrames : depth;
        const uint64_t s = slot.seq.load(std::memory_order_relaxed);
        const uint64_t odd = (s & 1u) ? s : (s + 1u);

        slot.seq.store(odd, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_release);

        slot.flags = flags;
        slot.invocation_id = invocation_id;
        slot.symbol_generation = symbol_generation;
        slot.binding_kind = binding_kind;
        slot.depth = clamped_depth;
        if (clamped_depth > 0u && frames != nullptr) {
            std::memcpy(
                slot.frames,
                frames,
                static_cast<std::size_t>(clamped_depth) * sizeof(mw_stack_slot_frame_v1));
        }

        slot.seq.store(odd + 1u, std::memory_order_release);
    }

    static void clear_slot(mw_stack_slot_v1& slot) noexcept {
        publish_slot(slot, 0u, 0u, 0u, MW_BINDING_UNKNOWN, nullptr, 0u);
    }

    // Append-only dictionary interning under mutex.
    // Writes string bytes and entries[id] BEFORE advancing string_bytes_used and entry_count
    // with release ordering so lock-free cross-process readers never observe partial entries.
    [[nodiscard]] std::optional<uint32_t> intern_method(
        std::string_view owner,
        std::string_view name,
        std::string_view desc,
        uint16_t flags = 0u) noexcept {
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
                return std::nullopt;
            }

            const uint32_t used = dict_.string_bytes_used.load(std::memory_order_relaxed);
            const std::size_t needed = owner.size() + name.size() + desc.size();
            if (needed > kMaxDictStringBytes || used > (kMaxDictStringBytes - static_cast<uint32_t>(needed))) {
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

    // RAII scope guard that clears MW_SLOT_FLAG_ACTIVE (flags=0, depth=0, even seq) on exit.
    // Preserves caller errno across slot clear.
    class SlotScope final {
    public:
        explicit SlotScope(mw_stack_slot_v1* slot) noexcept : slot_(slot) {}
        ~SlotScope() noexcept { clear(); }

        SlotScope(const SlotScope&) = delete;
        SlotScope& operator=(const SlotScope&) = delete;
        SlotScope(SlotScope&&) = delete;
        SlotScope& operator=(SlotScope&&) = delete;

        void clear() noexcept {
            if (slot_ != nullptr) {
                const int saved_errno = errno;
                clear_slot(*slot_);
                slot_ = nullptr;
                errno = saved_errno;
            }
        }

    private:
        mw_stack_slot_v1* slot_;
    };

private:
    alignas(64) mw_stack_slot_v1 slots_[kMaxSlots]{};
    mw_stack_dict_v1 dict_{};
    std::atomic<uint64_t> invocation_counter_{0u};
    std::atomic<uint64_t> symbol_generation_{1u};
    std::mutex dict_mutex_;
    std::unordered_map<std::string, uint32_t> dict_index_;
};

}  // namespace mazewall::stack_slot

#endif  // MAZEWALL_STACK_SLOT_TABLE_HPP
