#pragma once

#include <cstdint>
#include <string_view>

namespace mazewall::live {

enum class LiveBindingKind {
    unsupported,
    unix_open0,
    unix_openat0,
    fis_open0,
    fos_open0,
    raf_open0,
};

// Decoupled JNI binding IDs (method identity in JDK native dispatchers / streams).
inline constexpr std::uint32_t kBindingOpen0 = 1u;
inline constexpr std::uint32_t kBindingOpenat0 = 2u;
inline constexpr std::uint32_t kBindingFisOpen0 = 3u;
inline constexpr std::uint32_t kBindingFosOpen0 = 4u;
inline constexpr std::uint32_t kBindingRafOpen0 = 5u;
inline constexpr std::uint32_t kAllBindingsMask = 0x1fu;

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
    if (binding >= kBindingOpen0 && binding <= kBindingRafOpen0) {
        return 1u << (binding - 1u);
    }
    return 0u;
}

[[nodiscard]] constexpr std::uint32_t binding_for_jdk_symbol(std::string_view symbol) noexcept {
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_open0") return kBindingOpen0;
    if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_openat0") return kBindingOpenat0;
    if (symbol == "Java_java_io_FileInputStream_open0") return kBindingFisOpen0;
    if (symbol == "Java_java_io_FileOutputStream_open0") return kBindingFosOpen0;
    if (symbol == "Java_java_io_RandomAccessFile_open0") return kBindingRafOpen0;
    return 0u;
}

[[nodiscard]] constexpr std::string_view expected_library_basename_for_binding(std::uint32_t binding) noexcept {
    switch (binding) {
        case kBindingOpen0:
        case kBindingOpenat0:
            return "libnio.so";
        case kBindingFisOpen0:
        case kBindingFosOpen0:
        case kBindingRafOpen0:
            return "libjava.so";
        default:
            return {};
    }
}

[[nodiscard]] constexpr std::string_view path_basename(std::string_view path) noexcept {
    const auto slash = path.find_last_of('/');
    return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

[[nodiscard]] constexpr bool is_primordial_bind_allowed(
    std::uint32_t binding,
    std::string_view dli_fname) noexcept {
    const auto expected = expected_library_basename_for_binding(binding);
    return !expected.empty() && !dli_fname.empty() && path_basename(dli_fname) == expected;
}

[[nodiscard]] constexpr LiveBindingKind binding_kind_for(std::uint32_t binding) noexcept {
    switch (binding) {
        case kBindingOpen0: return LiveBindingKind::unix_open0;
        case kBindingOpenat0: return LiveBindingKind::unix_openat0;
        case kBindingFisOpen0: return LiveBindingKind::fis_open0;
        case kBindingFosOpen0: return LiveBindingKind::fos_open0;
        case kBindingRafOpen0: return LiveBindingKind::raf_open0;
        default: return LiveBindingKind::unsupported;
    }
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
        if (owner == "Ljava/io/FileInputStream;" && name == "open0" && descriptor == "(Ljava/lang/String;)V") {
            return LiveBindingKind::fis_open0;
        }
        if (owner == "Ljava/io/FileOutputStream;" && name == "open0" && descriptor == "(Ljava/lang/String;Z)V") {
            return LiveBindingKind::fos_open0;
        }
        if (owner == "Ljava/io/RandomAccessFile;" && name == "open0" && descriptor == "(Ljava/lang/String;I)V") {
            return LiveBindingKind::raf_open0;
        }
        return LiveBindingKind::unsupported;
    }
};

} // namespace mazewall::live
