#pragma once

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/fs.h>
#include <memory>
#include <stdexcept>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>

#include "secure_atomic_io.hpp"

#pragma GCC visibility push(hidden)
namespace mazewall::profiler {

enum class BoundaryEventKind : std::uint32_t {
    unknown = 0,
    unlink0 = 1,
    unlinkat0 = 2,
    mkdir0 = 3,
    rmdir0 = 4,
    rename0 = 5,
    renameat0 = 6,
    chmod0 = 7,
    net_connect0 = 8,
    net_bind0 = 9,
    process_fork_and_exec = 10,
    unix_domain_connect0 = 11,
    unix_domain_bind0 = 12,
};

struct BoundaryEventInput {
    std::array<char, 256> path1{};
    std::array<char, 256> path2{};
    std::array<unsigned char, 16> addr_bytes{};
    std::uint32_t namespace_pid = 0;
    std::uint32_t namespace_tid = 0;
    std::uint32_t failures = 0;
    std::uint32_t path1_length = 0;
    std::uint32_t path2_length = 0;
    std::uint32_t arg1 = 0;
    std::uint32_t addr_family = 0;
    std::uint32_t addr_len = 0;
    std::int32_t dirfd1 = -1;
    std::int32_t dirfd2 = -1;
    std::uint64_t bridge_start = 0;
    std::uint64_t bridge_end = 0;
    std::uint64_t ordinal = 0;
    BoundaryEventKind kind = BoundaryEventKind::unknown;
};

struct BoundaryEventToken {
    static constexpr std::uint32_t invalid_slot = UINT32_MAX;
    std::uint32_t slot = invalid_slot;
    std::uint64_t invocation_id = 0;
};

struct BoundaryEventBridge {
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    std::uint64_t ordinal = 0;
    std::uint32_t tid = 0;
    std::uint32_t failures = 0;
    bool initialized = false;
};
static_assert(sizeof(BoundaryEventBridge) <= 40);
static_assert(std::atomic<std::uint32_t>::is_always_lock_free && std::atomic<std::uint64_t>::is_always_lock_free);

class BoundaryEventRecorder {
public:
    using Clock = bool (*)(std::uint64_t&) noexcept;
    using Tid = std::int64_t (*)() noexcept;
    using PathReader = bool (*)(std::uint64_t, char*, std::uint32_t&) noexcept;

    static constexpr std::uint32_t production_capacity = 16384;
    static constexpr std::uint32_t bridge_capacity = 256;
    static constexpr std::size_t header_size = 128;
    static constexpr std::size_t record_size = 640;
    static constexpr std::size_t max_path_bytes = 256;
    static constexpr std::uint32_t clock_failure = 1;
    static constexpr std::uint32_t input_failure = 2;
    static constexpr std::uint32_t identity_failure = 4;
    static constexpr std::uint32_t original_absent = 8;
    static constexpr std::uint32_t family_unix = 1;
    static constexpr std::uint32_t family_ipv4 = 2;
    static constexpr std::uint32_t family_ipv6 = 10;

    BoundaryEventRecorder(std::uint32_t capacity, Clock clock, Tid tid, PathReader reader)
        : capacity_(capacity), clock_(clock), tid_(tid), reader_(reader), pid_(static_cast<std::uint32_t>(::getpid())) {
        if (capacity == 0 || capacity > production_capacity || !clock || !tid || !reader) {
            throw std::invalid_argument("invalid boundary-event recorder bounds or readers");
        }
        slots_ = std::make_unique<Slot[]>(capacity);
    }

    BoundaryEventBridge* reserve_bridge() noexcept {
        auto index = bridges_reserved_.load(std::memory_order_relaxed);
        while (index < bridge_capacity) {
            if (bridges_reserved_.compare_exchange_weak(index, index + 1, std::memory_order_relaxed)) {
                return &bridges_[index];
            }
        }
        return nullptr;
    }

    BoundaryEventInput init_input(BoundaryEventBridge* bridge, BoundaryEventKind kind) noexcept {
        BoundaryEventInput input;
        input.kind = kind;
        input.namespace_pid = pid_;
        if (bridge == nullptr) {
            input.failures = input_failure | identity_failure;
            return input;
        }
        if (!bridge->initialized) {
            bridge->initialized = true;
            const bool start_valid = clock_(bridge->start);
            const auto tid = tid_();
            const bool end_valid = clock_(bridge->end);
            if (!start_valid || !end_valid || bridge->start == 0 || bridge->end < bridge->start) {
                bridge->failures |= clock_failure;
            }
            if (tid <= 0 || tid > UINT32_MAX) {
                bridge->failures |= identity_failure;
            } else {
                bridge->tid = static_cast<std::uint32_t>(tid);
            }
        }
        input.namespace_tid = bridge->tid;
        input.bridge_start = bridge->start;
        input.bridge_end = bridge->end;
        input.failures = bridge->failures;
        input.ordinal = ++bridge->ordinal;
        if (input.ordinal == 0) input.failures |= identity_failure;
        return input;
    }

    void capture_path1(BoundaryEventInput& input, std::uint64_t pointer) noexcept {
        if (!reader_(pointer, input.path1.data(), input.path1_length) ||
            input.path1_length == 0 || input.path1_length > input.path1.size() ||
            input.path1[input.path1_length - 1] != '\0') {
            input.failures |= input_failure;
            input.path1_length = 0;
            input.path1.fill(0);
        }
    }

    void capture_path2(BoundaryEventInput& input, std::uint64_t pointer) noexcept {
        if (!reader_(pointer, input.path2.data(), input.path2_length) ||
            input.path2_length == 0 || input.path2_length > input.path2.size() ||
            input.path2[input.path2_length - 1] != '\0') {
            input.failures |= input_failure;
            input.path2_length = 0;
            input.path2.fill(0);
        }
    }

    void set_path1_bytes(BoundaryEventInput& input, const char* data, std::size_t length) noexcept {
        if (data == nullptr || length == 0 || length >= input.path1.size()) {
            input.failures |= input_failure;
            input.path1_length = 0;
            input.path1.fill(0);
            return;
        }
        for (std::size_t i = 0; i < length; ++i) {
            if (data[i] == '\0') {
                input.path1_length = static_cast<std::uint32_t>(i + 1);
                if (i == 0) {
                    input.failures |= input_failure;
                    input.path1_length = 0;
                    input.path1.fill(0);
                } else {
                    std::memcpy(input.path1.data(), data, i);
                    input.path1[i] = '\0';
                }
                return;
            }
        }
        std::memcpy(input.path1.data(), data, length);
        input.path1[length] = '\0';
        input.path1_length = static_cast<std::uint32_t>(length + 1);
    }

    void set_addr(BoundaryEventInput& input, const unsigned char* bytes, std::uint32_t len, std::uint32_t port) noexcept {
        input.arg1 = port;
        if (bytes == nullptr || (len != 4 && len != 16)) {
            input.failures |= input_failure;
            input.addr_family = 0;
            input.addr_len = 0;
            input.addr_bytes.fill(0);
            return;
        }
        input.addr_family = (len == 4) ? family_ipv4 : family_ipv6;
        input.addr_len = len;
        input.addr_bytes.fill(0);
        std::memcpy(input.addr_bytes.data(), bytes, len);
    }

    void set_unix_addr(BoundaryEventInput& input, const char* data, std::size_t length) noexcept {
        input.addr_family = family_unix;
        if (length == 0) {
            input.addr_len = 0;
            input.path1.fill(0);
            input.path1_length = 0;
            return;
        }
        if (data == nullptr || length >= input.path1.size() || std::memchr(data, '\0', length) != nullptr) {
            input.addr_len = 0;
            input.failures |= input_failure;
            input.path1_length = 0;
            input.path1.fill(0);
            return;
        }
        input.addr_len = static_cast<std::uint32_t>(length);
        std::memcpy(input.path1.data(), data, length);
        input.path1[length] = '\0';
        input.path1_length = static_cast<std::uint32_t>(length + 1);
    }

    void set_exec_arg_block(BoundaryEventInput& input, const char* block, std::size_t block_len, std::int32_t argc) noexcept {
        input.arg1 = (argc > 0) ? static_cast<std::uint32_t>(argc) : 0U;
        if (block == nullptr || block_len == 0) {
            input.path2.fill(0);
            input.path2_length = 0;
            input.dirfd2 = 0;
            return;
        }
        const std::size_t copied_len = block_len < input.path2.size() ? block_len : input.path2.size();
        std::memcpy(input.path2.data(), block, copied_len);
        input.path2_length = static_cast<std::uint32_t>(copied_len);
        input.dirfd2 = (block_len > input.path2.size()) ? 1 : 0;
    }

    BoundaryEventToken begin(const BoundaryEventInput& input, std::uint64_t id,
                             std::uint64_t execution_id, bool original_present) noexcept {
        if (closed_.load(std::memory_order_acquire)) return {};
        attempted_.fetch_add(1, std::memory_order_relaxed);
        const auto index = reserved_.fetch_add(1, std::memory_order_relaxed);
        if (closed_.load(std::memory_order_acquire) || index >= capacity_) {
            overflow_.fetch_add(1, std::memory_order_relaxed);
            return {};
        }
        auto& slot = slots_[index];
        auto failures = input.failures;
        std::uint64_t time = 0;
        if (!clock_(time) || time == 0 || time < input.bridge_end) failures |= clock_failure;
        if (id == 0 || execution_id == 0 || input.namespace_pid != pid_ ||
            input.namespace_tid == 0 || input.ordinal == 0) {
            failures |= identity_failure;
        }
        if (!original_present) failures |= original_absent;
        if (input.kind == BoundaryEventKind::unknown) failures |= input_failure;

        slot.put(4, failures, 4);
        slot.put(8, id);
        slot.put(16, input.ordinal);
        slot.put(24, input.namespace_pid, 4);
        slot.put(28, input.namespace_tid, 4);
        slot.put(32, time);
        slot.put(48, execution_id);
        slot.put(56, static_cast<std::uint32_t>(input.kind), 4);
        slot.put(64, static_cast<std::uint32_t>(input.dirfd1), 4);
        slot.put(68, static_cast<std::uint32_t>(input.dirfd2), 4);
        slot.put(72, input.arg1, 4);
        slot.put(76, input.addr_family, 4);
        slot.put(80, input.addr_len, 4);
        slot.put(84, original_present ? 1U : 0U, 4);
        slot.put(88, input.path1_length, 4);
        slot.put(92, input.path2_length, 4);
        std::memcpy(slot.fields.data() + (96 - 4), input.addr_bytes.data(), input.addr_bytes.size());
        std::memcpy(slot.fields.data() + (112 - 4), input.path1.data(), input.path1.size());
        std::memcpy(slot.fields.data() + (368 - 4), input.path2.data(), input.path2.size());

        if (failures & clock_failure) clock_failures_.fetch_add(1, std::memory_order_relaxed);
        if (failures & input_failure) input_failures_.fetch_add(1, std::memory_order_relaxed);
        if (failures & identity_failure) identity_failures_.fetch_add(1, std::memory_order_relaxed);
        slot.commit.store(1, std::memory_order_release);
        entered_.fetch_add(1, std::memory_order_relaxed);
        return {static_cast<std::uint32_t>(index), id};
    }

    void finish(BoundaryEventToken token, std::int32_t result) noexcept {
        if (token.slot >= capacity_) return;
        auto& slot = slots_[token.slot];
        if (slot.commit.load(std::memory_order_acquire) != 1 || slot.get(8) != token.invocation_id) return;
        std::uint64_t time = 0;
        if (!clock_(time) || time == 0 || time < slot.get(32)) {
            const auto prev = __atomic_fetch_or(
                reinterpret_cast<std::uint32_t*>(slot.fields.data()), clock_failure, __ATOMIC_RELAXED);
            if (!(prev & clock_failure)) clock_failures_.fetch_add(1, std::memory_order_relaxed);
        }
        slot.put(40, time);
        slot.put(60, static_cast<std::uint32_t>(result), 4);
        slot.commit.store(3, std::memory_order_release);
        returned_.fetch_add(1, std::memory_order_relaxed);
    }

    bool write(const std::string& destination, std::uint32_t session, bool producer_closed) noexcept {
        closed_.store(true, std::memory_order_release);
        return secure_io::write_file_atomic_with(
            destination,
            [&](int fd) noexcept {
                std::array<unsigned char, record_size> bytes{};
                std::memcpy(bytes.data(), "MZBE", 4);
                put(bytes.data(), 4, 1, 2);
                put(bytes.data(), 6, header_size, 2);
                put(bytes.data(), 8, record_size, 4);
                put(bytes.data(), 12, capacity_, 4);
                put(bytes.data(), 16, session);
                put(bytes.data(), 24, attempted_.load(std::memory_order_relaxed));
                const auto reserved = reserved_.load(std::memory_order_acquire);
                put(bytes.data(), 32, reserved);
                put(bytes.data(), 40, entered_.load(std::memory_order_relaxed));
                put(bytes.data(), 48, returned_.load(std::memory_order_relaxed));
                put(bytes.data(), 56, overflow_.load(std::memory_order_relaxed));
                put(bytes.data(), 64, clock_failures_.load(std::memory_order_relaxed));
                put(bytes.data(), 72, input_failures_.load(std::memory_order_relaxed));
                put(bytes.data(), 80, identity_failures_.load(std::memory_order_relaxed));
                put(bytes.data(), 88, producer_closed ? 1U : 0U);
                put(bytes.data(), 96, pid_);
                bool ok = secure_io::write_all(fd, bytes.data(), header_size);
                for (std::uint64_t i = 0; ok && i < reserved && i < capacity_; ++i) {
                    bytes.fill(0);
                    const auto commit = slots_[i].commit.load(std::memory_order_acquire);
                    put(bytes.data(), 0, commit, 4);
                    if (commit == 3) {
                        std::memcpy(bytes.data() + 4, slots_[i].fields.data(), record_size - 4);
                    } else if (commit != 0) {
                        // Entry-only snapshot: read failures atomically and avoid return_time (40) / result (60).
                        const auto failures = __atomic_load_n(
                            reinterpret_cast<const std::uint32_t*>(slots_[i].fields.data()), __ATOMIC_RELAXED);
                        put(bytes.data(), 4, failures, 4);
                        std::memcpy(bytes.data() + 8, slots_[i].fields.data() + (8 - 4), 40 - 8);
                        std::memcpy(bytes.data() + 48, slots_[i].fields.data() + (48 - 4), 60 - 48);
                        std::memcpy(bytes.data() + 64, slots_[i].fields.data() + (64 - 4), record_size - 64);
                    }
                    ok = secure_io::write_all(fd, bytes.data(), bytes.size());
                }
                return ok;
            },
            true,
            false,
            nullptr,
            true,
            true);
    }

private:
    static void put(unsigned char* bytes, std::size_t offset, std::uint64_t value, int width = 8) noexcept {
        for (int i = 0; i < width; ++i) bytes[offset + i] = static_cast<unsigned char>(value >> (8 * i));
    }

    struct Slot {
        std::atomic<std::uint32_t> commit{0};
        std::array<unsigned char, record_size - 4> fields{};

        void put(std::size_t offset, std::uint64_t value, int width = 8) noexcept {
            BoundaryEventRecorder::put(fields.data(), offset - 4, value, width);
        }

        std::uint64_t get(std::size_t offset, int width = 8) const noexcept {
            std::uint64_t value = 0;
            for (int i = 0; i < width; ++i) value |= std::uint64_t(fields[offset - 4 + i]) << (8 * i);
            return value;
        }
    };
    static_assert(sizeof(Slot) == record_size);

    std::uint32_t capacity_;
    Clock clock_;
    Tid tid_;
    PathReader reader_;
    std::uint32_t pid_;
    std::unique_ptr<Slot[]> slots_;
    std::atomic<std::uint64_t> attempted_{0};
    std::atomic<std::uint64_t> reserved_{0};
    std::atomic<std::uint64_t> entered_{0};
    std::atomic<std::uint64_t> returned_{0};
    std::atomic<std::uint64_t> overflow_{0};
    std::atomic<std::uint64_t> clock_failures_{0};
    std::atomic<std::uint64_t> input_failures_{0};
    std::atomic<std::uint64_t> identity_failures_{0};
    std::atomic<bool> closed_{false};
    std::array<BoundaryEventBridge, bridge_capacity> bridges_{};
    std::atomic<std::uint32_t> bridges_reserved_{0};
};
static_assert(sizeof(BoundaryEventRecorder) <= 256 + 256 * sizeof(BoundaryEventBridge));

template <typename Callable>
auto invoke_boundary_event(BoundaryEventRecorder* recorder, const BoundaryEventInput& input,
                           std::uint64_t id, std::uint64_t execution_id,
                           bool original_present, Callable&& callable) -> decltype(callable()) {
    if (recorder == nullptr) return callable();
    const int incoming_errno = errno;
    const auto token = recorder->begin(input, id, execution_id, original_present);
    errno = incoming_errno;
    if constexpr (std::is_void_v<decltype(callable())>) {
        callable();
        const int original_errno = errno;
        recorder->finish(token, 0);
        errno = original_errno;
        return;
    } else {
        auto result = callable();
        const int original_errno = errno;
        recorder->finish(token, static_cast<std::int32_t>(result));
        errno = original_errno;
        return result;
    }
}

} // namespace mazewall::profiler
#pragma GCC visibility pop
