#include "live_startup_binding.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mazewall::profiler::integrity {
namespace {
constexpr std::array<std::string_view, 30> roles{
    "agent", "java", "libjvm", "libjava", "libnio", "libc", "loader", "libstdc++", "libgcc_s", "libm",
    "libdl", "libpthread", "librt", "libnet", "libjli", "libjimage", "libmanagement", "libmanagement_ext",
    "libsyslookup", "libzip", "libsimdsort", "release", "modules", "helper", "enforcer", "kotlin_stdlib",
    "serialization_core", "serialization_json", "jetbrains_annotations", "managed_fixture"};
constexpr std::array<std::string_view, 7> classpath{
    "helper", "enforcer", "kotlin_stdlib", "serialization_core", "serialization_json", "jetbrains_annotations", "managed_fixture"};
constexpr std::array<std::string_view, 5> runtime{
    "runtime_version", "vm_name", "vendor", "os_name", "os_arch"};

bool utf8(std::string_view s) {
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i++]);
        if (c == 0) return false;
        if (c < 0x80) continue;
        unsigned count = 0;
        std::uint32_t cp = 0;
        if (c >= 0xc2 && c <= 0xdf) { count = 1; cp = c & 0x1f; }
        else if (c >= 0xe0 && c <= 0xef) { count = 2; cp = c & 0x0f; }
        else if (c >= 0xf0 && c <= 0xf4) { count = 3; cp = c & 7; }
        else return false;
        if (count > s.size() - i) return false;
        for (unsigned j = 0; j < count; ++j) {
            const auto d = static_cast<unsigned char>(s[i++]);
            if ((d & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3f);
        }
        if ((count == 2 && cp < 0x800) || (count == 3 && cp < 0x10000)
                || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) return false;
    }
    return true;
}
int digit(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}
bool decode(std::string_view in, std::string& out) {
    if (in.empty() || in.size() > 5462 || in.size() % 4 == 1) return false;
    std::uint32_t accumulator = 0;
    unsigned bits = 0;
    std::string decoded;
    decoded.reserve(in.size() * 3 / 4);
    for (char c : in) {
        const auto value = digit(c);
        if (value < 0) return false;
        accumulator = (accumulator << 6) | static_cast<unsigned>(value);
        bits += 6;
        if (bits >= 8) { bits -= 8; decoded.push_back(static_cast<char>((accumulator >> bits) & 255)); }
    }
    if ((bits && (accumulator & ((1u << bits) - 1u))) || decoded.size() > 4096 || !utf8(decoded)) return false;
    out = std::move(decoded);
    return true;
}
bool hash(std::string_view s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
bool path(std::string_view s) {
    if (s.size() < 2 || s[0] != '/' || s.back() == '/' || s.find("//") != s.npos) return false;
    std::size_t start = 1;
    while (start < s.size()) {
        auto end = s.find('/', start);
        if (end == s.npos) end = s.size();
        const auto component = s.substr(start, end - start);
        if (component == "." || component == "..") return false;
        start = end + 1;
    }
    return true;
}
std::vector<std::string> split(std::string_view line) {
    std::vector<std::string> out;
    while (true) {
        const auto pos = line.find('\t');
        out.emplace_back(line.substr(0, pos));
        if (pos == line.npos) return out;
        line.remove_prefix(pos + 1);
    }
}
bool role_name_valid(std::string_view s) {
    if (s.empty() || s.size() > 48) return false;
    return std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '.' || c == '-';
    });
}
bool soname_valid(std::string_view s) {
    if (s.empty() || s.size() > 64 || s == "." || s == "..") return false;
    return std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
            || c == '_' || c == '.' || c == '+' || c == '-';
    });
}
bool class_name_valid(std::string_view s) {
    if (s.empty()) return false;
    bool start = true;
    for (char c : s) {
        if (c == '.') {
            if (start) return false;
            start = true;
            continue;
        }
        const bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
        if (!alpha && (start || c < '0' || c > '9')) return false;
        start = false;
    }
    return !start;
}
bool build_id_hex(std::string_view s) {
    return !s.empty() && s.size() <= 128 && s.size() % 2 == 0
        && std::all_of(s.begin(), s.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        });
}
bool parse_hex_offset(std::string_view s, std::uintptr_t& out) {
    if (s.size() < 3 || s.size() > 18 || s[0] != '0' || s[1] != 'x') return false;
    if (s[2] == '0') return false;
    std::uint64_t value = 0;
    for (std::size_t i = 2; i < s.size(); ++i) {
        const char c = s[i];
        std::uint64_t nibble = 0;
        if (c >= '0' && c <= '9') nibble = static_cast<std::uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') nibble = static_cast<std::uint64_t>(10 + (c - 'a'));
        else return false;
        if (value > (std::numeric_limits<std::uint64_t>::max() >> 4)) return false;
        value = (value << 4) | nibble;
    }
    if (value == 0 || value > std::numeric_limits<std::uintptr_t>::max()) return false;
    out = static_cast<std::uintptr_t>(value);
    return true;
}
ArtifactRole core_role_enum(std::string_view name) {
    if (name == "agent") return ArtifactRole::Agent;
    if (name == "java") return ArtifactRole::Java;
    if (name == "libjvm") return ArtifactRole::Libjvm;
    if (name == "libjava") return ArtifactRole::Libjava;
    if (name == "libnio") return ArtifactRole::Libnio;
    if (name == "libc") return ArtifactRole::Libc;
    if (name == "loader") return ArtifactRole::Loader;
    if (name == "release") return ArtifactRole::Release;
    if (name == "modules") return ArtifactRole::Modules;
    if (name == "helper") return ArtifactRole::Helper;
    if (name == "enforcer") return ArtifactRole::Enforcer;
    return ArtifactRole::ManagedFixture;
}
bool parse_manifest_v1(const std::vector<std::vector<std::string>>& rows, std::size_t pos, Manifest& parsed) {
    auto row = [&](std::string_view tag, std::size_t size) -> const std::vector<std::string>* {
        if (pos >= rows.size() || rows[pos].size() != size || rows[pos][0] != tag) return nullptr;
        return &rows[pos++];
    };
    auto exact = [&](std::string_view tag, std::string_view value) {
        const auto* r = row(tag, 2); return r && (*r)[1] == value;
    };
    parsed.version = 1;
    if (!exact("PROFILE", "CLOSED_V1") || !exact("VARIANT", "ONLY")) return false;
    const auto* source = row("SOURCE", 2);
    std::string value;
    if (!source || !decode((*source)[1], value)) return false;
    parsed.source = value;
    std::size_t runtime_index = 0;
    for (auto key : runtime) {
        const auto* r = row("RUNTIME", 3);
        if (!r || (*r)[1] != key || !decode((*r)[2], value)) return false;
        parsed.runtime[runtime_index++] = value;
    }
    for (const auto tag : {"PROCESSARGV", "JVMARG"}) {
        std::size_t count = 0;
        while (pos < rows.size() && rows[pos][0] == tag) {
            const auto* r = row(tag, 3);
            if (!r || count >= 128 || (*r)[1] != std::to_string(count++) || !decode((*r)[2], value)) return false;
            (std::string_view(tag) == "PROCESSARGV" ? parsed.process_args : parsed.jvm_args).push_back(value);
        }
        if (count == 0) return false;
    }
    std::vector<std::string> paths;
    for (std::size_t i = 0; i < roles.size(); ++i) {
        const auto* r = row("ARTIFACT", 7);
        std::string name, provenance;
        if (!r || (*r)[1] != std::to_string(i) || (*r)[2] != roles[i] || !decode((*r)[3], name)
                || !path(name) || std::find(paths.begin(), paths.end(), name) != paths.end()
                || !hash((*r)[4]) || !decode((*r)[6], provenance)) return false;
        const bool non_elf = roles[i] == "release" || roles[i] == "modules" || i >= 23;
        if (non_elf) { if ((*r)[5] != "sha256:" + (*r)[4]) return false; }
        else if (!build_id_hex((*r)[5])) return false;
        paths.push_back(name);
        parsed.artifacts.push_back(Artifact{
            static_cast<ArtifactRole>(i), std::move(name), (*r)[4], (*r)[5], std::move(provenance),
            std::string(roles[i]), !non_elf});
    }
    for (std::size_t i = 0; i < classpath.size(); ++i) {
        const auto* r = row("CLASSPATH", 3);
        if (!r || (*r)[1] != std::to_string(i) || (*r)[2] != classpath[i]) return false;
        parsed.classpath_indices.push_back(23 + i);
    }
    constexpr std::array<std::pair<std::string_view, std::string_view>, 12> witnesses{{
        {"io.mazewall.ffi.internal.LiveStackBootstrap", "helper"},
        {"io.mazewall.ffi.internal.ProductionDeploymentVerifier", "helper"},
        {"io.mazewall.ffi.internal.RealNativeStackContexts", "helper"},
        {"io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap", "enforcer"},
        {"io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt", "enforcer"},
        {"kotlin.jvm.internal.Intrinsics", "kotlin_stdlib"},
        {"kotlinx.serialization.KSerializer", "serialization_core"},
        {"kotlinx.serialization.json.Json", "serialization_json"},
        {"org.jetbrains.annotations.NotNull", "jetbrains_annotations"},
        {"io.mazewall.ffi.internal.OwnedStackScopingPackagedFixture", "managed_fixture"},
        {"io.mazewall.ffi.internal.OwnedStackScopingPackagedBridge", "managed_fixture"},
        {"io.mazewall.ffi.internal.OwnedStackScopingPackagedWorkload", "managed_fixture"}}};
    for (std::size_t i = 0; i < witnesses.size(); ++i) {
        const auto* r = row("WITNESS", 4);
        if (!r || (*r)[1] != std::to_string(i) || !decode((*r)[2], value)
                || value != witnesses[i].first || (*r)[3] != witnesses[i].second) return false;
        const auto role = std::find(roles.begin(), roles.end(), witnesses[i].second);
        if (role == roles.end()) return false;
        const auto idx = static_cast<std::size_t>(role - roles.begin());
        parsed.witnesses.push_back(Witness{value, static_cast<ArtifactRole>(idx), idx});
    }
    for (std::size_t i = 0; i < 2; ++i) {
        const auto* r = row("ROUTE", 3);
        if (!r || (*r)[1] != std::to_string(i) || (*r)[2] != (i == 0 ? "2" : "257")) return false;
        parsed.routes.push_back(i == 0 ? 2u : 257u);
    }
    for (std::size_t i = 0; i < 2; ++i) {
        const auto* r = row("CONDITIONAL", 4);
        if (!r || (*r)[1] != std::to_string(i) || (*r)[2] != (i == 0 ? "libzip" : "libsimdsort")
                || ((*r)[3] != "present" && (*r)[3] != "absent")) return false;
        parsed.conditional_images[i] = (*r)[3] == "present";
    }
    constexpr std::array<std::string_view, 2> binding_offsets{"0xe950", "0xe9e0"};
    for (std::size_t i = 0; i < 2; ++i) {
        const auto* r = row("BINDING", 5);
        if (!r || (*r)[1] != std::to_string(i) || (*r)[2] != std::to_string(i+1)
                || (*r)[3] != "libnio" || (*r)[4] != binding_offsets[i]) return false;
    }
    constexpr std::array<std::array<std::string_view, 4>, 10> dependencies{{
        {"libnio","0x15ee0","libc","0x127990"}, {"libnio","0x16100","libc","0x127a90"},
        {"libnio","0x15c18","libc","0x2a980"}, {"libnio","0x15f40","libjava","0x1a0a0"},
        {"libjvm","0x178cad0","libjvm","0xb03f90"}, {"libjvm","0x178cb08","libjvm","0xb01220"},
        {"libjvm","0x178cb58","libjvm","0xaf7300"}, {"libjvm","0x178cb70","libjvm","0xaf6980"},
        {"libjvm","0x178cb88","libjvm","0xb0f040"}, {"libjvm","0x178cba8","libjvm","0xb05e90"}}};
    for (std::size_t i = 0; i < dependencies.size(); ++i) {
        const auto* r = row("DEPENDENCY", 6);
        if (!r || (*r)[1] != std::to_string(i)) return false;
        for (std::size_t j = 0; j < 4; ++j) if ((*r)[j+2] != dependencies[i][j]) return false;
    }
    const auto* end = row("END", 1);
    return end && pos == rows.size();
}
bool parse_manifest_v2(const std::vector<std::vector<std::string>>& rows, std::size_t pos, Manifest& parsed) {
    auto row = [&](std::string_view tag, std::size_t size) -> const std::vector<std::string>* {
        if (pos >= rows.size() || rows[pos].size() != size || rows[pos][0] != tag) return nullptr;
        return &rows[pos++];
    };
    auto exact = [&](std::string_view tag, std::string_view value) {
        const auto* r = row(tag, 2); return r && (*r)[1] == value;
    };
    parsed.version = 2;
    if (!exact("PROFILE", "CLOSED_V1") || !exact("VARIANT", "ONLY")) return false;
    const auto* source = row("SOURCE", 2);
    std::string value;
    if (!source || !decode((*source)[1], value) || value.empty()) return false;
    parsed.source = value;
    std::size_t runtime_index = 0;
    for (auto key : runtime) {
        const auto* r = row("RUNTIME", 3);
        if (!r || (*r)[1] != key || !decode((*r)[2], value) || value.empty()) return false;
        parsed.runtime[runtime_index++] = value;
    }
    if (parsed.runtime[3] != "Linux" || parsed.runtime[4] != "amd64") return false;
    for (const auto tag : {"PROCESSARGV", "JVMARG"}) {
        std::size_t count = 0;
        while (pos < rows.size() && rows[pos][0] == tag) {
            const auto* r = row(tag, 3);
            if (!r || count >= 128 || (*r)[1] != std::to_string(count++) || !decode((*r)[2], value)) return false;
            (std::string_view(tag) == "PROCESSARGV" ? parsed.process_args : parsed.jvm_args).push_back(value);
        }
        if (count == 0) return false;
    }
    std::map<std::string, std::size_t> role_index;
    std::set<std::string> seen_paths;
    std::size_t artifact_count = 0;
    while (pos < rows.size() && rows[pos][0] == "ARTIFACT") {
        const auto* r = row("ARTIFACT", 8);
        if (!r || artifact_count >= 128 || (*r)[1] != std::to_string(artifact_count)) return false;
        const std::string& role_name = (*r)[2];
        const std::string& kind = (*r)[3];
        if (!role_name_valid(role_name) || (kind != "elf" && kind != "file")) return false;
        const bool is_elf = kind == "elf";
        std::string decoded_path, provenance;
        if (!decode((*r)[4], decoded_path) || !path(decoded_path) || !seen_paths.insert(decoded_path).second) return false;
        if (!hash((*r)[5])) return false;
        if (is_elf) {
            if (!build_id_hex((*r)[6])) return false;
        } else if ((*r)[6] != "sha256:" + (*r)[5]) {
            return false;
        }
        if (!decode((*r)[7], provenance) || provenance.empty()) return false;
        if (!role_index.emplace(role_name, artifact_count).second) return false;
        parsed.artifacts.push_back(Artifact{
            core_role_enum(role_name), std::move(decoded_path), (*r)[5], (*r)[6], std::move(provenance), role_name, is_elf});
        ++artifact_count;
    }
    if (artifact_count < 9) return false;
    constexpr std::array<std::string_view, 7> core_elf{"agent", "java", "libjvm", "libjava", "libnio", "libc", "loader"};
    constexpr std::array<std::string_view, 4> core_files{"release", "modules", "helper", "enforcer"};
    for (auto name : core_elf) {
        const auto it = role_index.find(std::string(name));
        if (it == role_index.end() || !parsed.artifacts[it->second].is_elf) return false;
    }
    for (auto name : core_files) {
        const auto it = role_index.find(std::string(name));
        if (it == role_index.end() || parsed.artifacts[it->second].is_elf) return false;
    }
    std::set<std::string> cp_roles;
    std::size_t cp_count = 0;
    while (pos < rows.size() && rows[pos][0] == "CLASSPATH") {
        const auto* r = row("CLASSPATH", 3);
        if (!r || cp_count >= 64 || (*r)[1] != std::to_string(cp_count++)) return false;
        const std::string& role_name = (*r)[2];
        if (role_name == "release" || role_name == "modules") return false;
        const auto it = role_index.find(role_name);
        if (it == role_index.end() || parsed.artifacts[it->second].is_elf) return false;
        if (!cp_roles.insert(role_name).second) return false;
        parsed.classpath_indices.push_back(it->second);
    }
    if (cp_count < 2 || !cp_roles.count("helper") || !cp_roles.count("enforcer")) return false;
    constexpr std::array<std::pair<std::string_view, std::string_view>, 5> core_witnesses{{
        {"io.mazewall.ffi.internal.LiveStackBootstrap", "helper"},
        {"io.mazewall.ffi.internal.ProductionDeploymentVerifier", "helper"},
        {"io.mazewall.ffi.internal.RealNativeStackContexts", "helper"},
        {"io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap", "enforcer"},
        {"io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt", "enforcer"}}};
    std::map<std::string, std::string> seen_witnesses;
    std::size_t witness_count = 0;
    while (pos < rows.size() && rows[pos][0] == "WITNESS") {
        const auto* r = row("WITNESS", 4);
        if (!r || witness_count >= 64 || (*r)[1] != std::to_string(witness_count++)) return false;
        std::string class_name;
        if (!decode((*r)[2], class_name) || !class_name_valid(class_name)) return false;
        const std::string& role_name = (*r)[3];
        if (!cp_roles.count(role_name)) return false;
        const auto idx = role_index.at(role_name);
        if (!seen_witnesses.emplace(class_name, role_name).second) return false;
        parsed.witnesses.push_back(Witness{std::move(class_name), parsed.artifacts[idx].role, idx});
    }
    if (witness_count < core_witnesses.size()) return false;
    for (const auto& [name, expected_role] : core_witnesses) {
        const auto it = seen_witnesses.find(std::string(name));
        if (it == seen_witnesses.end() || it->second != expected_role) return false;
    }
    std::size_t route_count = 0;
    while (pos < rows.size() && rows[pos][0] == "ROUTE") {
        const auto* r = row("ROUTE", 3);
        if (!r || route_count >= 2 || (*r)[1] != std::to_string(route_count++)) return false;
        std::uint32_t route = 0;
        if ((*r)[2] == "2") route = 2u;
        else if ((*r)[2] == "257") route = 257u;
        else return false;
        if (!parsed.routes.empty() && route <= parsed.routes.back()) return false;
        parsed.routes.push_back(route);
    }
    if (parsed.routes.empty()) return false;
    std::set<std::string> cond_roles, cond_sonames, absent_roles;
    std::size_t cond_count = 0;
    while (pos < rows.size() && rows[pos][0] == "CONDITIONAL") {
        const auto* r = row("CONDITIONAL", 5);
        if (!r || cond_count >= 16 || (*r)[1] != std::to_string(cond_count++)) return false;
        const std::string& role_name = (*r)[2];
        const std::string& soname = (*r)[3];
        const std::string& state = (*r)[4];
        if (!soname_valid(soname) || (state != "present" && state != "absent")) return false;
        if (std::find(core_elf.begin(), core_elf.end(), role_name) != core_elf.end()) return false;
        const auto it = role_index.find(role_name);
        if (it == role_index.end() || !parsed.artifacts[it->second].is_elf) return false;
        if (!cond_roles.insert(role_name).second || !cond_sonames.insert(soname).second) return false;
        const bool present = state == "present";
        if (!present) absent_roles.insert(role_name);
        parsed.conditional_roles.push_back(ConditionalImageEntry{role_name, soname, present});
    }
    std::size_t binding_count = 0;
    while (pos < rows.size() && rows[pos][0] == "BINDING") {
        const auto* r = row("BINDING", 5);
        if (!r || binding_count >= parsed.routes.size() || (*r)[1] != std::to_string(binding_count)) return false;
        const std::uint32_t expected_binding = parsed.routes[binding_count] == 2u ? 1u : 2u;
        if ((*r)[2] != std::to_string(expected_binding) || (*r)[3] != "libnio") return false;
        std::uintptr_t offset = 0;
        if (!parse_hex_offset((*r)[4], offset)) return false;
        parsed.bindings.push_back(BindingEntry{expected_binding, role_index.at("libnio"), offset});
        ++binding_count;
    }
    if (binding_count != parsed.routes.size()) return false;
    const auto* dispatch_jni = row("DISPATCH", 5);
    const auto* dispatch_jvmti = row("DISPATCH", 5);
    if (!dispatch_jni || !dispatch_jvmti) return false;
    if ((*dispatch_jni)[1] != "0" || (*dispatch_jni)[2] != "jni" || (*dispatch_jni)[3] != "libjvm") return false;
    if ((*dispatch_jvmti)[1] != "1" || (*dispatch_jvmti)[2] != "jvmti" || (*dispatch_jvmti)[3] != "libjvm") return false;
    std::uintptr_t jni_offset = 0, jvmti_offset = 0;
    if (!parse_hex_offset((*dispatch_jni)[4], jni_offset) || !parse_hex_offset((*dispatch_jvmti)[4], jvmti_offset)) return false;
    if (jni_offset == jvmti_offset) return false;
    parsed.dispatch = DispatchEntry{role_index.at("libjvm"), jni_offset, jvmti_offset};
    parsed.has_dispatch = true;
    std::size_t dep_count = 0;
    while (pos < rows.size() && rows[pos][0] == "DEPENDENCY") {
        const auto* r = row("DEPENDENCY", 6);
        if (!r || dep_count >= 32 || (*r)[1] != std::to_string(dep_count++)) return false;
        const std::string& owner_role = (*r)[2];
        const std::string& target_role = (*r)[4];
        const auto owner_it = role_index.find(owner_role);
        const auto target_it = role_index.find(target_role);
        if (owner_it == role_index.end() || target_it == role_index.end()) return false;
        if (!parsed.artifacts[owner_it->second].is_elf || !parsed.artifacts[target_it->second].is_elf) return false;
        if (absent_roles.count(owner_role) || absent_roles.count(target_role)) return false;
        std::uintptr_t slot_offset = 0, target_offset = 0;
        if (!parse_hex_offset((*r)[3], slot_offset) || !parse_hex_offset((*r)[5], target_offset)) return false;
        parsed.dependencies.push_back(DependencyEntry{owner_it->second, slot_offset, target_it->second, target_offset});
    }
    if (dep_count == 0) return false;
    const auto* end = row("END", 1);
    return end && pos == rows.size();
}
}
bool parse_manifest(std::string_view bytes, Manifest& result) {
    if (bytes.empty() || bytes.size() > 262144 || bytes.back() != '\n'
            || bytes.find('\r') != bytes.npos || bytes.find('\0') != bytes.npos) return false;
    std::vector<std::vector<std::string>> rows;
    while (!bytes.empty()) {
        const auto end = bytes.find('\n');
        if (end == bytes.npos || end == 0 || end > 8192 || rows.size() >= 1024) return false;
        for (char c : bytes.substr(0, end)) if (static_cast<unsigned char>(c) > 0x7f) return false;
        rows.push_back(split(bytes.substr(0, end)));
        bytes.remove_prefix(end + 1);
    }
    if (rows.empty() || rows[0].size() != 2 || rows[0][0] != "MAZEWALL-MANIFEST") return false;
    Manifest parsed;
    bool ok = false;
    if (rows[0][1] == "1") ok = parse_manifest_v1(rows, 1, parsed);
    else if (rows[0][1] == "2") ok = parse_manifest_v2(rows, 1, parsed);
    if (!ok) return false;
    result = std::move(parsed);
    return true;
}
}
