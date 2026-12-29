#include "live_startup_binding.hpp"
#include "private_sha256.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <new>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace mazewall::profiler::integrity;
extern "C" int __real_open(const char*, int, ...);
extern "C" int __real_openat(int, const char*, int, ...);
extern "C" int __real_close(int);
extern "C" int __real_fstat(int, struct stat*);
extern "C" ssize_t __real_read(int, void*, std::size_t);
namespace {
enum class Kind { Directory, LiveDirectory, Binding, Manifest, Cmdline, UidMap };
std::string root;
struct Ownership { Kind kind; unsigned generation; };
std::map<int, Ownership> owned;
std::vector<unsigned> physically_closed;
unsigned next_generation = 0;
bool interrupt_read = false, change_file = false, fail_close = false, missing = false, throw_read = false;
bool foreign_dir_uid = false, foreign_file_uid = false;
unsigned binding_stats = 0;
void require(bool value) { if (!value) { std::cerr << "capture fault test failed\n"; std::exit(1); } }
int track(int fd, Kind kind) { if (fd >= 0) require(owned.emplace(fd, Ownership{kind, ++next_generation}).second); return fd; }
std::string hex(const std::array<std::uint8_t, 32>& bytes) {
    constexpr char chars[] = "0123456789abcdef";
    std::string out;
    for (auto byte : bytes) { out.push_back(chars[byte >> 4]); out.push_back(chars[byte & 15]); }
    return out;
}
void reset() {
    require(owned.empty()); binding_stats = 0; physically_closed.clear(); next_generation = 0;
    interrupt_read = change_file = fail_close = missing = throw_read = false;
    foreign_dir_uid = foreign_file_uid = false;
}
void write(const std::filesystem::path& path, const std::string& bytes) {
    std::ofstream file(path, std::ios::binary | std::ios::out); require(file.good());
    file.write(bytes.data(), static_cast<std::streamsize>(bytes.size())); require(file.good());
    file.close();
    require(::chmod(path.c_str(), 0644) == 0);
}
void set_mode(const std::filesystem::path& path, mode_t mode) {
    require(::chmod(path.c_str(), mode) == 0);
}
std::string make_binding(std::string_view live_dir, const std::string& manifest_hex) {
    return "MAZEWALL-BINDING\t1\nMANIFEST\t"
        + base64url_encode_canonical(std::string(live_dir) + "/distribution.v1")
        + "\t" + manifest_hex + "\nEND\n";
}
std::string make_cmdline(const Manifest& parsed) {
    std::string out;
    for (const auto& arg : parsed.process_args) { out += arg; out.push_back('\0'); }
    return out;
}
std::string rewrite_manifest_live_dir(std::string manifest, std::string_view live_dir) {
    Manifest parsed;
    require(parse_manifest(manifest, parsed));
    std::size_t agent_idx = 0;
    for (std::size_t i = 0; i < parsed.artifacts.size(); ++i) {
        if (parsed.artifacts[i].role_name == "agent") { agent_idx = i; break; }
    }
    const std::string old_arg = "-agentpath:" + parsed.artifacts[agent_idx].path + "=live-stack=only";
    const std::string new_arg = old_arg + ",live-dir=" + std::string(live_dir);
    const std::string old_b64 = base64url_encode_canonical(old_arg);
    const std::string new_b64 = base64url_encode_canonical(new_arg);
    std::size_t pos = 0;
    unsigned replacements = 0;
    while ((pos = manifest.find(old_b64, pos)) != std::string::npos) {
        manifest.replace(pos, old_b64.size(), new_b64);
        pos += new_b64.size();
        ++replacements;
    }
    require(replacements == 2);
    return manifest;
}
}
extern "C" int __wrap_open(const char* path, int flags, ...) {
    if (std::strcmp(path, "/") == 0) {
        require((flags & (O_DIRECTORY | O_NOFOLLOW)) == (O_DIRECTORY | O_NOFOLLOW));
        return track(__real_open(root.c_str(), flags), Kind::Directory);
    }
    if (std::strcmp(path, "/proc/self/cmdline") == 0)
        return track(__real_open((root + "/cmdline").c_str(), flags), Kind::Cmdline);
    if (std::strcmp(path, "/proc/self/uid_map") == 0)
        return track(__real_open((root + "/uid_map").c_str(), flags), Kind::UidMap);
    errno = ENOENT; return -1;
}
extern "C" int __wrap_openat(int fd, const char* path, int flags, ...) {
    require(owned.count(fd) != 0);
    if (std::strcmp(path, "startup-binding.v1") == 0 && missing) { errno = ENOENT; return -1; }
    Kind kind = Kind::Directory;
    if (std::strcmp(path, "live") == 0) kind = Kind::LiveDirectory;
    if (std::strcmp(path, "startup-binding.v1") == 0) kind = Kind::Binding;
    if (std::strcmp(path, "distribution.v1") == 0) kind = Kind::Manifest;
    if (kind == Kind::Binding || kind == Kind::Manifest)
        require((flags & (O_NOFOLLOW | O_NONBLOCK)) == (O_NOFOLLOW | O_NONBLOCK));
    return track(__real_openat(fd, path, flags), kind);
}
extern "C" int __wrap_close(int fd) {
    const auto it = owned.find(fd); require(it != owned.end());
    const auto acquisition = it->second; owned.erase(it);
    const int result = __real_close(fd);
    if (result == 0) {
        require(std::find(physically_closed.begin(), physically_closed.end(), acquisition.generation) == physically_closed.end());
        physically_closed.push_back(acquisition.generation);
    }
    if (result == 0 && fail_close && acquisition.kind == Kind::LiveDirectory) { errno = EIO; return -1; }
    return result;
}
extern "C" int __wrap_fstat(int fd, struct stat* st) {
    const int result = __real_fstat(fd, st);
    if (result == 0) {
        const auto kind = owned.at(fd).kind;
        if (foreign_dir_uid && kind == Kind::LiveDirectory) st->st_uid = ::geteuid() + 1;
        if (foreign_file_uid && kind == Kind::Binding) st->st_uid = ::geteuid() + 1;
        if (kind == Kind::Binding && ++binding_stats == 2 && change_file) ++st->st_size;
    }
    return result;
}
extern "C" ssize_t __wrap_read(int fd, void* buffer, std::size_t size) {
    require(owned.count(fd) != 0);
    if (throw_read) { throw_read = false; throw std::bad_alloc(); }
    if (interrupt_read) { interrupt_read = false; errno = EINTR; return -1; }
    return __real_read(fd, buffer, size);
}
int main(int argc, char** argv) {
    require(argc == 3);
    std::ifstream file(argv[1]); require(file.good());
    const std::string manifest{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    Sha256 sha; std::array<std::uint8_t, 32> digest{};
    require(sha.update(reinterpret_cast<const std::uint8_t*>(manifest.data()), manifest.size()) && sha.finish(digest));
    const auto binding = make_binding("/etc/mazewall/live", hex(digest));
    struct ScopedTempDir {
        std::string path;
        pid_t owner_pid;
        ~ScopedTempDir() {
            if (::getpid() == owner_pid && !path.empty()) {
                std::error_code ec;
                std::filesystem::remove_all(path, ec);
            }
        }
    };
    std::string pattern = std::string(argv[2]) + "/startup-fixture-XXXXXX";
    require(::mkdtemp(pattern.data()) != nullptr); root = pattern;
    ScopedTempDir temp_dir{root, ::getpid()};
    const auto root_path = std::filesystem::path(root);
    set_mode(root_path, 0755);
    const auto etc_dir = root_path / "etc";
    const auto mazewall_dir = etc_dir / "mazewall";
    const auto live = mazewall_dir / "live";
    require(std::filesystem::create_directories(live));
    set_mode(etc_dir, 0755);
    set_mode(mazewall_dir, 0755);
    set_mode(live, 0755);
    write(live / "startup-binding.v1", binding); write(live / "distribution.v1", manifest);
    write(root_path / "uid_map", "         0          0 4294967295\n");
    Manifest parsed;
    require(parse_manifest(manifest, parsed));
    std::string cmdline = make_cmdline(parsed);
    write(root_path / "cmdline", cmdline);
    StartupSnapshot snapshot;
    reset(); interrupt_read = true;
    require(capture_startup(snapshot).disposition == CaptureDisposition::Ready); require(owned.empty());
    reset(); missing = true;
    require(capture_startup(snapshot).disposition == CaptureDisposition::Absent); require(owned.empty());
    reset(); missing = fail_close = true;
    require(capture_startup(snapshot).disposition == CaptureDisposition::Invalid); require(owned.empty());
    reset(); change_file = true;
    require(capture_startup(snapshot).disposition == CaptureDisposition::Invalid); require(owned.empty());
    reset(); throw_read = true;
    try { (void) capture_startup(snapshot); require(false); }
    catch (const std::bad_alloc&) { require(owned.empty()); }
    cmdline.push_back('\0');
    write(root_path / "cmdline", cmdline);
    reset(); require(capture_startup(snapshot).disposition == CaptureDisposition::Invalid); require(owned.empty());

    // Restore valid cmdline for configurable live-dir security checks.
    cmdline = make_cmdline(parsed);
    write(root_path / "cmdline", cmdline);

    // 1. Custom explicit live-dir succeeds with matching binding & cmdline.
    const std::string custom_dir = "/opt/custom/live";
    const auto opt_dir = root_path / "opt";
    const auto custom_parent = opt_dir / "custom";
    const auto custom_live = custom_parent / "live";
    require(std::filesystem::create_directories(custom_live));
    set_mode(opt_dir, 0755);
    set_mode(custom_parent, 0755);
    set_mode(custom_live, 0755);
    const std::string custom_manifest = rewrite_manifest_live_dir(manifest, custom_dir);
    Sha256 custom_sha; std::array<std::uint8_t, 32> custom_digest{};
    require(custom_sha.update(reinterpret_cast<const std::uint8_t*>(custom_manifest.data()), custom_manifest.size())
            && custom_sha.finish(custom_digest));
    const auto custom_binding = make_binding(custom_dir, hex(custom_digest));
    write(custom_live / "startup-binding.v1", custom_binding);
    write(custom_live / "distribution.v1", custom_manifest);
    Manifest custom_parsed;
    require(parse_manifest(custom_manifest, custom_parsed));
    write(root_path / "cmdline", make_cmdline(custom_parsed));
    reset();
    require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Ready);
    require(snapshot.binding.manifest_path == custom_dir + "/distribution.v1");
    require(owned.empty());

    // 2. Missing explicit live-dir fails closed (Invalid, not Absent).
    reset();
    require(capture_startup(snapshot, "/opt/missing/live", true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());

    // 3. Symlink leaf directory rejected.
    const auto sym_leaf = custom_parent / "sym_live";
    std::filesystem::create_directory_symlink(custom_live, sym_leaf);
    reset();
    require(capture_startup(snapshot, "/opt/custom/sym_live", true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());

    // 4. Symlink ancestor directory rejected.
    const auto sym_ancestor = opt_dir / "link_parent";
    std::filesystem::create_directory_symlink(custom_parent, sym_ancestor);
    reset();
    require(capture_startup(snapshot, "/opt/link_parent/live", true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());

    // 5. Group-writable (0775), world-writable (0777), and sticky-world-writable (01777) leaf dirs rejected.
    for (mode_t bad_mode : {mode_t(0775), mode_t(0777), mode_t(01777)}) {
        set_mode(custom_live, bad_mode);
        reset();
        require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Invalid);
        require(owned.empty());
    }
    set_mode(custom_live, 0755);

    // 6. Non-sticky world-writable ancestor rejected.
    set_mode(custom_parent, 0777);
    reset();
    require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());
    set_mode(custom_parent, 0755);

    // 7. Group-writable binding or manifest file rejected.
    set_mode(custom_live / "startup-binding.v1", 0664);
    reset();
    require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());
    set_mode(custom_live / "startup-binding.v1", 0644);
    set_mode(custom_live / "distribution.v1", 0664);
    reset();
    require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());
    set_mode(custom_live / "distribution.v1", 0644);

    // 8. Foreign st_uid on leaf directory or binding file rejected.
    reset(); foreign_dir_uid = true;
    require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());
    reset(); foreign_file_uid = true;
    require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());

    // 9. Non-initial user namespace rejected.
    write(root_path / "uid_map", "         0       1000          1\n");
    reset();
    require(capture_startup(snapshot, custom_dir, true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());
    write(root_path / "uid_map", "         0          0 4294967295\n");

    // 10. Mismatch between live-dir option and binding manifest path rejected.
    const auto other_live = custom_parent / "other";
    require(std::filesystem::create_directories(other_live));
    set_mode(other_live, 0755);
    write(other_live / "startup-binding.v1", custom_binding);
    write(other_live / "distribution.v1", custom_manifest);
    reset();
    require(capture_startup(snapshot, "/opt/custom/other", true).disposition == CaptureDisposition::Invalid);
    require(owned.empty());

    // 11. Injection / implicit JVM option environment variables rejected fail-closed.
    for (const char* env_var : {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "LD_PRELOAD", "LD_AUDIT"}) {
        require(::setenv(env_var, "injected", 1) == 0);
        reset();
        const auto res = capture_startup(snapshot, custom_dir, true);
        require(::unsetenv(env_var) == 0);
        require(res.disposition == CaptureDisposition::Invalid && res.error == EPERM);
        require(owned.empty());
    }
}
