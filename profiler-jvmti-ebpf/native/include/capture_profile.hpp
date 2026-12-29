#pragma once

#include "binding_manifest.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace mazewall::profiler {

/** Immutable, bounded native-binding admission profile parsed before the JVM starts. */
class CaptureProfile final {
public:
    [[nodiscard]] static constexpr CaptureProfile full() noexcept { return CaptureProfile(true, 0); }

    [[nodiscard]] static std::optional<CaptureProfile> parse(std::string_view specification) {
        if (specification == "full") return full();
        if (specification == "jdk25-unix-openat0") return CaptureProfile(false, bit(BindingKind::unix_openat0));
        if (specification == "files") {
            return CaptureProfile(
                false,
                bit(BindingKind::unix_open0) |
                    bit(BindingKind::unix_openat0) |
                    bit(BindingKind::unix_close0) |
                    bit(BindingKind::unix_unlink0) |
                    bit(BindingKind::unix_unlinkat0) |
                    bit(BindingKind::unix_mkdir0) |
                    bit(BindingKind::unix_rmdir0) |
                    bit(BindingKind::unix_rename0) |
                    bit(BindingKind::unix_renameat0) |
                    bit(BindingKind::unix_chmod0) |
                    bit(BindingKind::unix_stat0) |
                    bit(BindingKind::unix_lstat0) |
                    bit(BindingKind::unix_access0) |
                    bit(BindingKind::fis_open0) |
                    bit(BindingKind::fos_open0) |
                    bit(BindingKind::raf_open0) |
                    bit(BindingKind::file_close_int_fd));
        }
        if (specification == "network") {
            return CaptureProfile(
                false,
                bit(BindingKind::net_socket0) |
                    bit(BindingKind::net_bind0) |
                    bit(BindingKind::net_connect0) |
                    bit(BindingKind::net_accept) |
                    bit(BindingKind::datagram_send0) |
                    bit(BindingKind::unix_domain_connect0) |
                    bit(BindingKind::unix_domain_bind0));
        }
        if (specification == "process") {
            return CaptureProfile(false, bit(BindingKind::process_fork_and_exec));
        }
        if (specification.empty()) return std::nullopt;

        std::uint64_t selected = 0;
        std::size_t start = 0;
        while (start < specification.size()) {
            const auto end = specification.find('+', start);
            const auto name = specification.substr(start, end == std::string_view::npos ? specification.size() - start : end - start);
            const auto kind = BindingManifest::from_name(name);
            if (kind == BindingKind::unsupported) return std::nullopt;
            const auto selected_bit = bit(kind);
            if ((selected & selected_bit) != 0) return std::nullopt;
            selected |= selected_bit;
            if (end == std::string_view::npos) break;
            start = end + 1;
        }
        return selected == 0 ? std::nullopt : std::optional<CaptureProfile>(CaptureProfile(false, selected));
    }

    [[nodiscard]] constexpr bool is_full() const noexcept { return full_; }

    [[nodiscard]] constexpr bool admits(BindingKind kind) const noexcept {
        return kind != BindingKind::unsupported && (full_ || (selected_ & bit(kind)) != 0);
    }

    [[nodiscard]] std::string canonical_spec() const {
        if (full_) return "full";
        std::string result;
        for (const auto kind : BindingManifest::supported_bindings) {
            if (!admits(kind)) continue;
            if (!result.empty()) result += '+';
            result += BindingManifest::name(kind);
        }
        return result;
    }

private:
    constexpr CaptureProfile(bool full, std::uint64_t selected) noexcept : full_(full), selected_(selected) {}

    [[nodiscard]] static constexpr std::uint64_t bit(BindingKind kind) noexcept {
        return kind == BindingKind::unsupported ? 0ULL : 1ULL << BindingManifest::index(kind);
    }

    bool full_;
    std::uint64_t selected_;
};

} // namespace mazewall::profiler
