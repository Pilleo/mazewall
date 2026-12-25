#include "live_startup_binding.hpp"

#include <algorithm>
#include <utility>

namespace mazewall::profiler::integrity {
bool valid_live_dir_path(std::string_view path) noexcept {
    if (path.size() < 2 || path.size() > 4000 || path.front() != '/' || path.back() == '/'
            || path.find("//") != std::string_view::npos) {
        return false;
    }
    std::size_t start = 1;
    while (start < path.size()) {
        auto end = path.find('/', start);
        if (end == std::string_view::npos) end = path.size();
        const auto part = path.substr(start, end - start);
        if (part.empty() || part.size() > 255 || part == "." || part == "..") return false;
        for (char c : part) {
            const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '+';
            if (!allowed) return false;
        }
        start = end + 1;
    }
    return true;
}

std::string base64url_encode_canonical(std::string_view input) {
    constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((input.size() + 2) / 3) * 4);
    std::uint32_t acc = 0;
    unsigned bits = 0;
    for (unsigned char c : input) {
        acc = (acc << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(table[(acc >> bits) & 0x3f]);
        }
    }
    if (bits > 0) {
        out.push_back(table[(acc << (6 - bits)) & 0x3f]);
    }
    return out;
}

bool parse_binding(std::string_view bytes, Binding& result, std::string_view expected_live_dir) {
    if (!valid_live_dir_path(expected_live_dir)) return false;
    std::string expected_manifest_path(expected_live_dir);
    expected_manifest_path += "/distribution.v1";
    std::string prefix = "MAZEWALL-BINDING\t1\nMANIFEST\t";
    prefix += base64url_encode_canonical(expected_manifest_path);
    prefix += "\t";
    constexpr std::string_view suffix = "\nEND\n";
    if (bytes.size() > 16384 || bytes.size() != prefix.size() + 64 + suffix.size()
            || !bytes.starts_with(prefix) || !bytes.ends_with(suffix)) return false;
    const auto hash = bytes.substr(prefix.size(), 64);
    if (!std::all_of(hash.begin(), hash.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) return false;
    Binding valid{std::string(hash), std::move(expected_manifest_path)};
    result = std::move(valid);
    return true;
}
}
