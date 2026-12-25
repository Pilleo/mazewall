#pragma once

#include <jni.h>
#include <cstdint>
#include <fcntl.h>

namespace mazewall::live {

static_assert(sizeof(jlong) == sizeof(uint64_t) && sizeof(jint) == sizeof(uint32_t));
inline constexpr uint32_t open_needs_mode_creat = static_cast<uint32_t>(O_CREAT);
inline constexpr uint32_t open_needs_mode_tmpfile = static_cast<uint32_t>(O_TMPFILE);
#if defined(__x86_64__)
static_assert(open_needs_mode_creat == 0x40u && open_needs_mode_tmpfile == 0x410000u);
#elif defined(__aarch64__)
static_assert(open_needs_mode_creat == 0x40u && open_needs_mode_tmpfile == 0x404000u);
#else
static_assert((open_needs_mode_tmpfile & static_cast<uint32_t>(O_DIRECTORY)) == static_cast<uint32_t>(O_DIRECTORY));
#endif

// glibc open64/openat64 zero mode unless O_CREAT or full O_TMPFILE is set.
__attribute__((visibility("hidden"))) inline uint32_t effective_open_mode(jint flags, jint mode) noexcept {
    const auto raw_flags = static_cast<uint32_t>(flags);
    const bool needs_mode = (raw_flags & open_needs_mode_creat) != 0u ||
        (raw_flags & open_needs_mode_tmpfile) == open_needs_mode_tmpfile;
    return needs_mode ? static_cast<uint32_t>(mode) : 0u;
}

} // namespace mazewall::live
