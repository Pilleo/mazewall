#pragma once

#include <cstddef>

namespace mazewall::profiler {

/** A reusable raw stack is admissible only when every frame owns a lifetime guard. */
[[nodiscard]] inline bool canonical_raw_stack_admissible(
    std::size_t frames,
    std::size_t owned_guards) noexcept {
    return frames != 0 && owned_guards == frames;
}

} // namespace mazewall::profiler
