#include "live_startup_binding.hpp"
#include "private_sha256.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace mazewall::profiler::integrity {
namespace {
std::unique_ptr<const StartupSnapshot> installed_snapshot;
struct ReadResult { std::string bytes; int error = 0; bool absent = false; };
int close_once(int fd, int prior) {
    if (::close(fd) == 0) return prior;
    const int failure = errno;
    return prior ? prior : failure;
}
bool trusted_owner(uid_t owner, uid_t euid) noexcept {
    return owner == 0 || owner == euid;
}
bool trusted_dir_stat(const struct stat& st, uid_t euid, bool is_leaf) noexcept {
    if (!S_ISDIR(st.st_mode) || !trusted_owner(st.st_uid, euid)) return false;
    if ((st.st_mode & 0022) == 0) return true;
    return !is_leaf && st.st_uid == 0 && (st.st_mode & S_ISVTX) != 0;
}
bool trusted_file_stat(const struct stat& st, uid_t euid) noexcept {
    return S_ISREG(st.st_mode) && trusted_owner(st.st_uid, euid) && (st.st_mode & 0022) == 0;
}
int check_initial_user_namespace() {
    const int fd = ::open("/proc/self/uid_map", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno;
    std::string raw;
    int error = 0;
    try {
        std::array<char, 256> block{};
        while (true) {
            const auto n = ::read(fd, block.data(), block.size());
            if (n < 0) {
                const int failure = errno;
                if (failure == EINTR) continue;
                error = failure;
                break;
            }
            if (n == 0) break;
            if (static_cast<std::size_t>(n) > 1024 - raw.size()) {
                error = EPERM;
                break;
            }
            raw.append(block.data(), static_cast<std::size_t>(n));
        }
    } catch (...) {
        close_once(fd, 0);
        throw;
    }
    error = close_once(fd, error);
    if (error) return error;
    if (!raw.empty() && raw.back() == '\n') raw.pop_back();
    if (raw.empty() || raw.find('\0') != std::string::npos
            || raw.find('\r') != std::string::npos || raw.find('\n') != std::string::npos) {
        return EPERM;
    }
    std::vector<std::string_view> tokens;
    std::size_t pos = 0;
    while (pos < raw.size()) {
        while (pos < raw.size() && (raw[pos] == ' ' || raw[pos] == '\t')) ++pos;
        if (pos >= raw.size()) break;
        std::size_t end = pos;
        while (end < raw.size() && raw[end] != ' ' && raw[end] != '\t') ++end;
        tokens.emplace_back(raw.data() + pos, end - pos);
        pos = end;
    }
    if (tokens.size() != 3 || tokens[0] != "0" || tokens[1] != "0" || tokens[2] != "4294967295") {
        return EPERM;
    }
    return 0;
}
std::vector<std::string> split_live_dir(std::string_view live_dir) {
    std::vector<std::string> parts;
    std::size_t start = 1;
    while (start < live_dir.size()) {
        auto end = live_dir.find('/', start);
        if (end == std::string_view::npos) end = live_dir.size();
        parts.emplace_back(live_dir.substr(start, end - start));
        start = end + 1;
    }
    return parts;
}
ReadResult read_from_live_dir(
        std::string_view live_dir,
        const char* leaf,
        std::size_t limit,
        bool explicit_live_dir) {
    ReadResult result;
    if (!valid_live_dir_path(live_dir)) { result.error = EINVAL; return result; }
    const auto components = split_live_dir(live_dir);
    if (components.empty()) { result.error = EINVAL; return result; }
    const uid_t euid = ::geteuid();
    int directory = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) { result.error = errno; return result; }
    struct stat root_stat{};
    if (::fstat(directory, &root_stat) != 0) {
        const int failure = errno;
        result.error = close_once(directory, failure);
        return result;
    }
    if (!trusted_dir_stat(root_stat, euid, false)) {
        result.error = close_once(directory, EPERM);
        return result;
    }
    for (std::size_t i = 0; i < components.size(); ++i) {
        const bool is_leaf = (i + 1 == components.size());
        const int next = ::openat(directory, components[i].c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        const int opened_error = next < 0 ? errno : 0;
        const int close_error = close_once(directory, 0);
        const int failure = opened_error ? opened_error : close_error;
        if (failure) {
            result.absent = !explicit_live_dir && opened_error == ENOENT && !close_error;
            if (next >= 0) close_once(next, failure);
            result.error = failure;
            return result;
        }
        directory = next;
        struct stat dir_stat{};
        if (::fstat(directory, &dir_stat) != 0) {
            const int stat_error = errno;
            result.error = close_once(directory, stat_error);
            return result;
        }
        if (!trusted_dir_stat(dir_stat, euid, is_leaf)) {
            result.error = close_once(directory, EPERM);
            return result;
        }
    }
    const int fd = ::openat(directory, leaf, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    const int opened_error = fd < 0 ? errno : 0;
    const int closed_error = close_once(directory, 0);
    const int directory_error = opened_error ? opened_error : closed_error;
    if (directory_error) {
        result.absent = !explicit_live_dir && opened_error == ENOENT && !closed_error;
        if (fd >= 0) close_once(fd, directory_error);
        result.error = directory_error;
        return result;
    }
    try {
    struct stat before{};
    if (::fstat(fd, &before) != 0) result.error = errno;
    else if (!S_ISREG(before.st_mode) || before.st_size < 0 || static_cast<std::uint64_t>(before.st_size) > limit) result.error = EINVAL;
    else if (!trusted_file_stat(before, euid)) result.error = EPERM;
    if (!result.error) {
        result.bytes.resize(static_cast<std::size_t>(before.st_size));
        std::size_t offset = 0;
        while (offset < result.bytes.size()) {
            const auto n = ::read(fd, result.bytes.data() + offset, result.bytes.size() - offset);
            if (n < 0) { const int failure = errno; if (failure == EINTR) continue; result.error = failure; break; }
            if (n == 0) { result.error = EIO; break; }
            offset += static_cast<std::size_t>(n);
        }
        char extra;
        if (!result.error) {
            ssize_t n;
            do { n = ::read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
            if (n < 0) result.error = errno;
            else if (n != 0) result.error = EIO;
        }
        struct stat after{};
        if (!result.error && ::fstat(fd, &after) != 0) result.error = errno;
        if (!result.error && (before.st_dev != after.st_dev || before.st_ino != after.st_ino
                || before.st_uid != after.st_uid || before.st_mode != after.st_mode
                || before.st_size != after.st_size || before.st_mtim.tv_sec != after.st_mtim.tv_sec
                || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec || before.st_ctim.tv_sec != after.st_ctim.tv_sec
                || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)) result.error = EIO;
    }
    result.error = close_once(fd, result.error);
    return result;
    } catch (...) {
        close_once(fd, 0);
        throw;
    }
}
ReadResult process_cmdline() {
    ReadResult result;
    const int fd = ::open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { result.error = errno; return result; }
    try {
    std::array<char, 4096> block{};
    while (true) {
        const auto n = ::read(fd, block.data(), block.size());
        if (n < 0) { const int failure = errno; if (failure == EINTR) continue; result.error = failure; break; }
        if (!n) break;
        if (static_cast<std::size_t>(n) > 1048576 - result.bytes.size()) { result.error = E2BIG; break; }
        result.bytes.append(block.data(), static_cast<std::size_t>(n));
    }
    result.error = close_once(fd, result.error);
    return result;
    } catch (...) {
        close_once(fd, 0);
        throw;
    }
}
bool safe_log_path(std::string_view path) {
    if (path.size() < 2 || path.front() != '/' || path.back() == '/' || path.find("//") != path.npos) return false;
    std::size_t start = 1;
    while (start < path.size()) {
        auto end = path.find('/', start);
        if (end == path.npos) end = path.size();
        const auto part = path.substr(start, end - start);
        if (part == "." || part == "..") return false;
        for (char c : part) {
            const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
            if (!allowed) return false;
        }
        start = end + 1;
    }
    return true;
}
bool valid_heap_size_arg(std::string_view arg, std::string_view prefix) {
    if (!arg.starts_with(prefix)) return false;
    const auto rest = arg.substr(prefix.size());
    if (rest.size() < 2 || rest.size() > 10) return false;
    const char unit = rest.back();
    if (unit != 'k' && unit != 'K' && unit != 'm' && unit != 'M' && unit != 'g' && unit != 'G') return false;
    const auto digits = rest.substr(0, rest.size() - 1);
    if (digits.empty() || digits.size() > 9) return false;
    return std::all_of(digits.begin(), digits.end(), [](char c) { return c >= '0' && c <= '9'; });
}
bool valid_positive_int_arg(std::string_view arg, std::string_view prefix, std::size_t max_digits) {
    if (!arg.starts_with(prefix)) return false;
    const auto rest = arg.substr(prefix.size());
    if (rest.empty() || rest.size() > max_digits || rest.front() == '0') return false;
    return std::all_of(rest.begin(), rest.end(), [](char c) { return c >= '0' && c <= '9'; });
}
bool valid_ram_percentage_arg(std::string_view arg, std::string_view prefix) {
    if (!arg.starts_with(prefix)) return false;
    const auto rest = arg.substr(prefix.size());
    if (rest.empty() || rest.size() > 6) return false;
    const auto dot = rest.find('.');
    const auto int_part = dot == std::string_view::npos ? rest : rest.substr(0, dot);
    if (int_part.empty() || int_part.size() > 3) return false;
    if (int_part.size() > 1 && int_part.front() == '0') return false;
    unsigned int_val = 0;
    for (char c : int_part) {
        if (c < '0' || c > '9') return false;
        int_val = int_val * 10u + static_cast<unsigned>(c - '0');
    }
    if (int_val > 100u) return false;
    bool any_nonzero = int_val > 0u;
    if (dot != std::string_view::npos) {
        const auto frac_part = rest.substr(dot + 1);
        if (frac_part.empty() || frac_part.size() > 2) return false;
        for (char c : frac_part) {
            if (c < '0' || c > '9') return false;
            if (int_val == 100u && c != '0') return false;
            if (c != '0') any_nonzero = true;
        }
    }
    return any_nonzero;
}
bool valid_xlog_level(std::string_view level) {
    return level == "trace" || level == "debug" || level == "info"
        || level == "warning" || level == "error" || level == "off";
}
bool valid_xlog_decorator(std::string_view token) {
    return token == "time" || token == "uptime" || token == "timemillis" || token == "uptimemillis"
        || token == "timenanos" || token == "uptimenanos" || token == "pid" || token == "tid"
        || token == "level" || token == "tags" || token == "none";
}
bool valid_console_xlog_arg(std::string_view arg) {
    constexpr std::string_view kPrefix = "-Xlog:";
    if (!arg.starts_with(kPrefix)) return false;
    const auto body = arg.substr(kPrefix.size());
    if (body.empty() || body.size() > 256) return false;
    std::vector<std::string_view> parts;
    std::size_t pos = 0;
    while (true) {
        const auto colon = body.find(':', pos);
        const auto part = colon == std::string_view::npos ? body.substr(pos) : body.substr(pos, colon - pos);
        if (part.empty()) return false;
        parts.push_back(part);
        if (parts.size() > 3) return false;
        if (colon == std::string_view::npos) break;
        pos = colon + 1;
    }
    // Part 0: what (<tags>[=<level>],...)
    const auto what = parts[0];
    if (what.size() > 128) return false;
    pos = 0;
    while (true) {
        const auto comma = what.find(',', pos);
        const auto clause = comma == std::string_view::npos ? what.substr(pos) : what.substr(pos, comma - pos);
        if (clause.empty()) return false;
        const auto eq = clause.find('=');
        const auto tags = eq == std::string_view::npos ? clause : clause.substr(0, eq);
        if (tags.empty()) return false;
        for (char c : tags) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || c == '_' || c == '+' || c == '*';
            if (!ok) return false;
        }
        if (eq != std::string_view::npos) {
            const auto level = clause.substr(eq + 1);
            if (!valid_xlog_level(level)) return false;
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    // Part 1 (optional): output must be strictly stdout or stderr.
    if (parts.size() >= 2 && parts[1] != "stdout" && parts[1] != "stderr") return false;
    // Part 2 (optional): decorators.
    if (parts.size() == 3) {
        const auto decs = parts[2];
        if (decs.size() > 128) return false;
        pos = 0;
        while (true) {
            const auto comma = decs.find(',', pos);
            const auto tok = comma == std::string_view::npos ? decs.substr(pos) : decs.substr(pos, comma - pos);
            if (!valid_xlog_decorator(tok)) return false;
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
    }
    return true;
}
bool valid_app_property_arg(std::string_view arg, std::string_view& out_key) {
    constexpr std::string_view kPrefix = "-Dapp.";
    if (!arg.starts_with(kPrefix)) return false;
    const auto eq = arg.find('=');
    if (eq == std::string_view::npos || eq <= kPrefix.size()) return false;
    const auto subkey = arg.substr(kPrefix.size(), eq - kPrefix.size());
    if (subkey.empty() || subkey.size() > 96 || subkey.front() == '.' || subkey.back() == '.'
            || subkey.find("..") != std::string_view::npos) {
        return false;
    }
    for (char c : subkey) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    const auto val = arg.substr(eq + 1);
    if (val.size() > 512) return false;
    for (unsigned char c : val) {
        if (c < 0x20u || c > 0x7eu) return false;
    }
    out_key = arg.substr(2, eq - 2);
    return true;
}
bool valid_main_class(const std::string& main) {
    if (main.empty()) return false;
    bool component_start = true;
    for (char c : main) {
        if (c == '.') { if (component_start) return false; component_start = true; continue; }
        const bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
        if (!letter && (component_start || c < '0' || c > '9')) return false;
        component_start = false;
    }
    return !component_start;
}
bool find_role(const Manifest& manifest, std::string_view name, std::size_t& index) {
    for (std::size_t i = 0; i < manifest.artifacts.size(); ++i) {
        if (manifest.artifacts[i].role_name == name) { index = i; return true; }
    }
    return false;
}
bool is_absent_conditional(const Manifest& manifest, const std::string& role_name) {
    for (const auto& entry : manifest.conditional_roles) {
        if (entry.role == role_name && !entry.present) return true;
    }
    return false;
}
bool valid_add_modules_arg(std::string_view arg) {
    constexpr std::string_view kPrefix = "--add-modules=";
    if (!arg.starts_with(kPrefix)) return false;
    const auto body = arg.substr(kPrefix.size());
    if (body.empty() || body.size() > 512) return false;
    std::set<std::string_view> seen;
    bool has_enforcer = false;
    std::size_t pos = 0;
    while (true) {
        const auto comma = body.find(',', pos);
        const auto token = comma == std::string_view::npos ? body.substr(pos) : body.substr(pos, comma - pos);
        if (token.empty() || token.front() == '.' || token.back() == '.'
                || token.find("..") != std::string_view::npos) {
            return false;
        }
        if (token == "ALL-MODULE-PATH" || token == "ALL-SYSTEM" || token == "ALL-DEFAULT") {
            return false;
        }
        for (char c : token) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '.';
            if (!ok) return false;
        }
        if (seen.size() >= 16 || !seen.insert(token).second) return false;
        if (token == "dev.mazewall.enforcer") has_enforcer = true;
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    return has_enforcer;
}
bool supported_launch_v2(const Manifest& manifest, std::string_view live_dir, bool explicit_live_dir) {
    if (!valid_live_dir_path(live_dir)) return false;
    std::size_t java_idx = 0, agent_idx = 0;
    if (!find_role(manifest, "java", java_idx) || !find_role(manifest, "agent", agent_idx)) return false;
    if (manifest.artifacts.size() < 9 || manifest.artifacts.size() > 640
            || manifest.modulepath_indices.size() < 2 || manifest.modulepath_indices.size() > 512
            || manifest.classpath_indices.size() < 1 || manifest.classpath_indices.size() > 512
            || manifest.jvm_args.size() < 10 || manifest.jvm_args.size() > 64
            || manifest.process_args.size() < manifest.jvm_args.size() + 4
            || manifest.process_args.size() > 128
            || manifest.process_args[0] != manifest.artifacts[java_idx].path) return false;
    const auto& agent_path = manifest.artifacts[agent_idx].path;
    if (agent_path.find('=') != std::string::npos) return false;
    for (std::size_t i = 0; i < manifest.jvm_args.size(); ++i) {
        if (manifest.process_args[1 + i] != manifest.jvm_args[i]) return false;
    }
    std::string expected_modulepath;
    for (const auto idx : manifest.modulepath_indices) {
        if (idx >= manifest.artifacts.size()) return false;
        const auto& entry = manifest.artifacts[idx].path;
        if (entry.find(':') != std::string::npos || entry.find('*') != std::string::npos) return false;
        if (!expected_modulepath.empty()) expected_modulepath.push_back(':');
        expected_modulepath += entry;
    }
    const auto expected_agent = explicit_live_dir
        ? "-agentpath:" + agent_path + "=live-stack=only,live-dir=" + std::string(live_dir)
        : "-agentpath:" + agent_path + "=live-stack=only";
    const std::array<std::string, 9> mandatory{
        "-XX:+DisableAttachMechanism",
        "-XX:-EnableDynamicAgentLoading",
        "-Xshare:off",
        "-XX:-EnableJVMCI",
        "--enable-native-access=dev.mazewall.platform",
        "--illegal-native-access=deny",
        "--sun-misc-unsafe-memory-access=deny",
        "--module-path=" + expected_modulepath,
        expected_agent};
    static constexpr std::array<std::string_view, 17> allowed_exact_optionals{
        "-XX:+UnlockExperimentalVMOptions",
        "--add-opens=java.base/sun.nio.fs=dev.mazewall.enforcer",
        "-XX:-CreateCoredumpOnCrash",
        "-XX:+UseG1GC",
        "-XX:+UseZGC",
        "-XX:+UseSerialGC",
        "-XX:+UseParallelGC",
        "-XX:+UseShenandoahGC",
        "-XX:+ZGenerational",
        "-XX:+AlwaysPreTouch",
        "-XX:+UseStringDeduplication",
        "-XX:+UseContainerSupport",
        "-XX:+ExitOnOutOfMemoryError",
        "-XX:+CrashOnOutOfMemoryError",
        "-XX:-OmitStackTraceInFastThrow",
        "-XX:+DisableExplicitGC",
        "-XX:+ParallelRefProcEnabled",
    };
    std::array<unsigned, 9> mandatory_seen{};
    unsigned add_modules_seen = 0;
    std::set<std::string_view> seen_exact_optionals;
    std::set<std::string_view> seen_param_prefixes;
    std::set<std::string_view> seen_console_xlogs;
    std::set<std::string_view> seen_app_keys;
    constexpr std::string_view log_prefix = "-Xlog:class+load=info:file=";
    constexpr std::string_view err_prefix = "-XX:ErrorFile=";
    for (const auto& arg : manifest.jvm_args) {
        const std::string_view view(arg);
        bool matched = false;
        for (std::size_t i = 0; i < mandatory.size(); ++i) {
            if (arg == mandatory[i]) { ++mandatory_seen[i]; matched = true; break; }
        }
        if (matched) continue;
        if (valid_add_modules_arg(view)) {
            ++add_modules_seen;
        } else if (std::find(allowed_exact_optionals.begin(), allowed_exact_optionals.end(), view) != allowed_exact_optionals.end()) {
            if (!seen_exact_optionals.insert(view).second) return false;
        } else if (view.starts_with(log_prefix)) {
            if (!seen_param_prefixes.insert(log_prefix).second || !safe_log_path(view.substr(log_prefix.size()))) return false;
        } else if (view.starts_with(err_prefix)) {
            if (!seen_param_prefixes.insert(err_prefix).second || !safe_log_path(view.substr(err_prefix.size()))) return false;
        } else if (valid_heap_size_arg(view, "-Xmx")) {
            if (!seen_param_prefixes.insert("-Xmx").second) return false;
        } else if (valid_heap_size_arg(view, "-Xms")) {
            if (!seen_param_prefixes.insert("-Xms").second) return false;
        } else if (valid_heap_size_arg(view, "-Xss")) {
            if (!seen_param_prefixes.insert("-Xss").second) return false;
        } else if (valid_heap_size_arg(view, "-XX:MaxMetaspaceSize=")) {
            if (!seen_param_prefixes.insert("-XX:MaxMetaspaceSize=").second) return false;
        } else if (valid_heap_size_arg(view, "-XX:MetaspaceSize=")) {
            if (!seen_param_prefixes.insert("-XX:MetaspaceSize=").second) return false;
        } else if (valid_heap_size_arg(view, "-XX:MaxDirectMemorySize=")) {
            if (!seen_param_prefixes.insert("-XX:MaxDirectMemorySize=").second) return false;
        } else if (valid_ram_percentage_arg(view, "-XX:InitialRAMPercentage=")) {
            if (!seen_param_prefixes.insert("-XX:InitialRAMPercentage=").second) return false;
        } else if (valid_ram_percentage_arg(view, "-XX:MaxRAMPercentage=")) {
            if (!seen_param_prefixes.insert("-XX:MaxRAMPercentage=").second) return false;
        } else if (valid_ram_percentage_arg(view, "-XX:MinRAMPercentage=")) {
            if (!seen_param_prefixes.insert("-XX:MinRAMPercentage=").second) return false;
        } else if (valid_positive_int_arg(view, "-XX:MaxGCPauseMillis=", 9)) {
            if (!seen_param_prefixes.insert("-XX:MaxGCPauseMillis=").second) return false;
        } else if (valid_positive_int_arg(view, "-XX:ActiveProcessorCount=", 4)) {
            if (!seen_param_prefixes.insert("-XX:ActiveProcessorCount=").second) return false;
        } else if (valid_positive_int_arg(view, "-XX:ConcGCThreads=", 4)) {
            if (!seen_param_prefixes.insert("-XX:ConcGCThreads=").second) return false;
        } else if (valid_positive_int_arg(view, "-XX:ParallelGCThreads=", 4)) {
            if (!seen_param_prefixes.insert("-XX:ParallelGCThreads=").second) return false;
        } else if (valid_console_xlog_arg(view)) {
            if (seen_console_xlogs.size() >= 4 || !seen_console_xlogs.insert(view).second) return false;
        } else {
            std::string_view prop_key;
            if (!valid_app_property_arg(view, prop_key)) return false;
            if (seen_app_keys.size() >= 32 || !seen_app_keys.insert(prop_key).second) return false;
        }
    }
    for (unsigned count : mandatory_seen) if (count != 1) return false;
    if (add_modules_seen != 1) return false;
    const auto cp_index = manifest.jvm_args.size() + 1;
    if (manifest.process_args[cp_index] != "-cp") return false;
    std::string classpath;
    for (const auto idx : manifest.classpath_indices) {
        if (idx >= manifest.artifacts.size()) return false;
        const auto& entry = manifest.artifacts[idx].path;
        if (entry.find(':') != std::string::npos || entry.find('*') != std::string::npos) return false;
        if (!classpath.empty()) classpath.push_back(':');
        classpath += entry;
    }
    if (manifest.process_args[cp_index + 1] != classpath) return false;
    if (!valid_main_class(manifest.process_args[cp_index + 2])) return false;
    for (std::size_t i = cp_index + 3; i < manifest.process_args.size(); ++i)
        if (manifest.process_args[i].empty() || manifest.process_args[i][0] == '@') return false;
    return true;
}
bool supported_launch(const Manifest& manifest, std::string_view live_dir, bool explicit_live_dir) {
    return manifest.version == 2 && supported_launch_v2(manifest, live_dir, explicit_live_dir);
}
std::string digest(const std::string& input) {
    Sha256 sha;
    std::array<std::uint8_t, 32> bytes{};
    if (!sha.update(reinterpret_cast<const std::uint8_t*>(input.data()), input.size()) || !sha.finish(bytes)) return {};
    constexpr char alphabet[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (auto b : bytes) { hex.push_back(alphabet[b >> 4]); hex.push_back(alphabet[b & 15]); }
    return hex;
}
}
bool supports_protected_launch(const Manifest& manifest, std::string_view live_dir, bool explicit_live_dir) {
    return supported_launch(manifest, live_dir, explicit_live_dir);
}
namespace {
bool has_forbidden_env_var() noexcept {
    constexpr std::array<const char*, 5> forbidden{
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "_JAVA_OPTIONS",
        "LD_PRELOAD",
        "LD_AUDIT",
    };
    for (const char* name : forbidden) {
        const char* value = std::getenv(name);
        if (value != nullptr && value[0] != '\0') return true;
    }
    return false;
}
}
CaptureResult capture_startup(StartupSnapshot& result, std::string_view live_dir, bool explicit_live_dir) {
    if (!valid_live_dir_path(live_dir)) return {CaptureDisposition::Invalid, EINVAL};
    if (has_forbidden_env_var()) return {CaptureDisposition::Invalid, EPERM};
    const auto binding_bytes = read_from_live_dir(live_dir, "startup-binding.v1", 16384, explicit_live_dir);
    if (binding_bytes.absent) return {CaptureDisposition::Absent, 0};
    if (binding_bytes.error) return {CaptureDisposition::Invalid, binding_bytes.error};
    if (const int ns_err = check_initial_user_namespace(); ns_err != 0) return {CaptureDisposition::Invalid, ns_err};
    StartupSnapshot candidate;
    if (!parse_binding(binding_bytes.bytes, candidate.binding, live_dir)) return {CaptureDisposition::Invalid, EINVAL};
    const auto manifest_bytes = read_from_live_dir(live_dir, "distribution.v1", 1048576, true);
    if (manifest_bytes.error) return {CaptureDisposition::Invalid, manifest_bytes.error};
    if (digest(manifest_bytes.bytes) != candidate.binding.manifest_sha256
            || !parse_manifest(manifest_bytes.bytes, candidate.manifest)) return {CaptureDisposition::Invalid, EINVAL};
    const auto process = process_cmdline();
    if (process.error) return {CaptureDisposition::Invalid, process.error};
    if (process.bytes.empty() || process.bytes.back() != '\0') return {CaptureDisposition::Invalid, EINVAL};
    std::vector<std::string> args;
    std::size_t offset = 0;
    while (offset < process.bytes.size()) {
        const auto end = process.bytes.find('\0', offset);
        if (end == std::string::npos || end == offset || end - offset > 65536 || args.size() >= 128)
            return {CaptureDisposition::Invalid, EINVAL};
        args.push_back(process.bytes.substr(offset, end - offset));
        offset = end + 1;
    }
    if (args != candidate.manifest.process_args || !supports_protected_launch(candidate.manifest, live_dir, explicit_live_dir))
        return {CaptureDisposition::Invalid, EINVAL};
    for (const auto& artifact : candidate.manifest.artifacts) {
        if (artifact.role_name != "corridor_plan") continue;
        if (artifact.is_elf || candidate.pinned_plan.has_value()) {
            return {CaptureDisposition::Invalid, EINVAL};
        }
        candidate.pinned_plan = PinnedCorridorPlan{artifact.path, artifact.sha256};
    }
    result = std::move(candidate);
    return {CaptureDisposition::Ready, 0};
}
namespace {
class OwnedFd final {
public:
    explicit OwnedFd(int fd) noexcept : fd_(fd) {}
    ~OwnedFd() { if (fd_ >= 0) (void)::close(fd_); }
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    int get() const noexcept { return fd_; }
    int release() noexcept { return std::exchange(fd_, -1); }
    void take(int fd) noexcept { fd_ = fd; }
    bool close() noexcept {
        const int fd = std::exchange(fd_, -1);
        if (fd < 0) return true;
        const int result = ::close(fd);
        const int failure = result == 0 ? 0 : errno;
        return failure == 0;
    }
private:
    int fd_;
};
bool measure_artifact(const Artifact& artifact, struct stat& identity) {
    OwnedFd directory(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (directory.get() < 0) return false;
    std::size_t start = 1;
    while (true) {
        const auto slash = artifact.path.find('/', start);
        const bool last = slash == std::string::npos;
        const auto name = artifact.path.substr(start, last ? std::string::npos : slash - start);
        const int flags = last ? O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW
                               : O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
        const int next = ::openat(directory.get(), name.c_str(), flags);
        const int open_error = next < 0 ? errno : 0;
        OwnedFd acquired(next);
        if (!directory.close() || open_error) return false;
        if (!last) {
            directory.take(acquired.release());
            start = slash + 1;
            continue;
        }
        struct stat before{};
        if (::fstat(acquired.get(), &before) != 0 || !S_ISREG(before.st_mode)
                || !artifact_size_allowed(before.st_size)) return false;
        Sha256 sha;
        std::array<std::uint8_t, 65536> block{};
        std::uint64_t total = 0;
        while (true) {
            const auto n = ::read(acquired.get(), block.data(), block.size());
            if (n < 0) { const int failure = errno; if (failure == EINTR) continue; return false; }
            if (n == 0) break;
            if (static_cast<std::uint64_t>(n) > (std::uint64_t{1} << 30) - total
                    || !sha.update(block.data(), static_cast<std::size_t>(n))) return false;
            total += static_cast<std::uint64_t>(n);
        }
        struct stat after{};
        if (::fstat(acquired.get(), &after) != 0 || total != static_cast<std::uint64_t>(before.st_size)
                || before.st_dev != after.st_dev || before.st_ino != after.st_ino || before.st_size != after.st_size
                || before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec
                || before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) return false;
        std::array<std::uint8_t, 32> hash{};
        if (!sha.finish(hash)) return false;
        constexpr char alphabet[] = "0123456789abcdef";
        std::string actual;
        actual.reserve(64);
        for (auto byte : hash) { actual.push_back(alphabet[byte >> 4]); actual.push_back(alphabet[byte & 15]); }
        if (actual != artifact.sha256 || !acquired.close()) return false;
        identity = after;
        return true;
    }
}
}
bool artifact_size_allowed(std::int64_t size) noexcept {
    return size >= 0 && static_cast<std::uint64_t>(size) <= (std::uint64_t{1} << 30);
}
bool verify_artifacts_v2(const Manifest& manifest, std::vector<FileIdentity>& measured) {
    if (manifest.artifacts.size() < 9 || manifest.artifacts.size() > 640) return false;
    std::vector<std::pair<dev_t, ino_t>> identities;
    std::vector<FileIdentity> candidate;
    identities.reserve(manifest.artifacts.size());
    candidate.reserve(manifest.artifacts.size());
    for (std::size_t i = 0; i < manifest.artifacts.size(); ++i) {
        const auto& artifact = manifest.artifacts[i];
        if (artifact.is_elf && is_absent_conditional(manifest, artifact.role_name)) {
            candidate.push_back(FileIdentity{0, 0});
            continue;
        }
        struct stat identity{};
        if (!measure_artifact(artifact, identity)) return false;
        const auto key = std::make_pair(identity.st_dev, identity.st_ino);
        if (std::find(identities.begin(), identities.end(), key) != identities.end()) return false;
        identities.push_back(key);
        candidate.push_back(FileIdentity{static_cast<std::uint64_t>(identity.st_dev), static_cast<std::uint64_t>(identity.st_ino)});
    }
    measured = std::move(candidate);
    return true;
}
bool verify_artifacts(const Manifest& manifest, std::vector<FileIdentity>& measured) {
    return manifest.version == 2 && verify_artifacts_v2(manifest, measured);
}
void install_startup_snapshot(StartupSnapshot&& snapshot) {
    if (installed_snapshot) throw std::logic_error("startup snapshot already installed");
    installed_snapshot = std::make_unique<const StartupSnapshot>(std::move(snapshot));
}
const StartupSnapshot* startup_snapshot() noexcept {
    return installed_snapshot.get();
}

}
