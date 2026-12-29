#pragma once

#include <cstdint>
#include <string_view>

namespace mazewall::live {

enum class LiveBindingKind {
    unsupported,
    unix_open0,
    unix_openat0,
};

// Decoupled JNI binding IDs (method identity in sun.nio.fs.UnixNativeDispatcher).
inline constexpr std::uint32_t kBindingOpen0 = 1u;
inline constexpr std::uint32_t kBindingOpenat0 = 2u;

// Decoupled kernel syscall ROUTE numbers (architecture-specific Linux syscall ABI).
inline constexpr std::uint32_t kRouteX86_64Open = 2u;
inline constexpr std::uint32_t kRouteX86_64Openat = 257u;
inline constexpr std::uint32_t kRouteAarch64Openat = 56u;

enum class TargetArch {
    X86_64,
    Aarch64,
    Unsupported,
};

[[nodiscard]] constexpr TargetArch parse_manifest_arch(std::string_view os_arch) noexcept {
    if (os_arch == "amd64") return TargetArch::X86_64;
    if (os_arch == "aarch64" || os_arch == "arm64") return TargetArch::Aarch64;
    return TargetArch::Unsupported;
}

[[nodiscard]] constexpr bool is_arch_supported_for_runtime(TargetArch arch) noexcept {
    // aarch64 runtime activation remains explicitly gated until ARM64 CI qualification.
    return arch == TargetArch::X86_64;
}

[[nodiscard]] constexpr std::uint32_t route_to_binding(TargetArch arch, std::uint32_t route) noexcept {
    switch (arch) {
        case TargetArch::X86_64:
            if (route == kRouteX86_64Open) return kBindingOpen0;
            if (route == kRouteX86_64Openat) return kBindingOpenat0;
            return 0u;
        case TargetArch::Aarch64:
            // ARM64 has no SYS_open; openat (56) is the sole open route and maps to openat0 (binding 2).
            if (route == kRouteAarch64Openat) return kBindingOpenat0;
            return 0u;
        case TargetArch::Unsupported:
            return 0u;
    }
    return 0u;
}

[[nodiscard]] constexpr std::uint32_t binding_mask_bit(std::uint32_t binding) noexcept {
    if (binding == kBindingOpen0) return 1u;
    if (binding == kBindingOpenat0) return 2u;
    return 0u;
}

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
