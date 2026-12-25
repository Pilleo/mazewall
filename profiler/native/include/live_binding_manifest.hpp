#pragma once

#include <string_view>

namespace mazewall::live {

enum class LiveBindingKind {
    unsupported,
    unix_open0,
    unix_openat0,
};

/**
 * Minimal exact HotSpot JDK binding classifier for Live Corridor (`libmazewall_live_stack.so`).
 * Kept strictly separate from the observational profiler's `binding_manifest.hpp` so adding
 * diagnostic profiler bindings never mutates the enforcement TCB.
 */
class LiveBindingManifest final {
public:
    [[nodiscard]] static constexpr LiveBindingKind classify(
        std::string_view owner,
        std::string_view name,
        std::string_view descriptor) noexcept {
        if (owner == "Lsun/nio/fs/UnixNativeDispatcher;") {
            if (name == "open0" && descriptor == "(JII)I") return LiveBindingKind::unix_open0;
            if (name == "openat0" && descriptor == "(IJII)I") return LiveBindingKind::unix_openat0;
        }
        return LiveBindingKind::unsupported;
    }
};

} // namespace mazewall::live
