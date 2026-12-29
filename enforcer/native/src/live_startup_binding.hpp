#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mazewall::profiler::integrity {
inline constexpr std::string_view kDefaultLiveDir = "/etc/mazewall/live";
struct Binding final {
    std::string manifest_sha256;
    std::string manifest_path;
};
enum class ArtifactRole {
    Agent, Java, Libjvm, Libjava, Libnio, Libc, Loader, Libstdcpp, Libgcc, Libm, Libdl, Libpthread, Librt,
    Libnet, Libjli, Libjimage, Libmanagement, LibmanagementExt, Libsyslookup, Libzip, Libsimdsort,
    Release, Modules, Helper, Enforcer, KotlinStdlib, SerializationCore, SerializationJson, Annotations, ManagedFixture
};
struct Artifact final {
    ArtifactRole role;
    std::string path;
    std::string sha256;
    std::string build_id;
    std::string provenance;
    std::string role_name;
    bool is_elf = false;
};
struct Witness final {
    std::string name;
    ArtifactRole role;
    std::size_t artifact_index = 0;
};
struct ConditionalImageEntry final {
    std::string role;
    std::string soname;
    bool present = false;
};
struct BindingEntry final {
    std::uint32_t binding = 0;
    std::size_t artifact_index = 0;
    std::uintptr_t entry_offset = 0;
};
struct DispatchEntry final {
    std::size_t artifact_index = 0;
    std::uintptr_t jni_offset = 0;
    std::uintptr_t jvmti_offset = 0;
};
struct DependencyEntry final {
    std::size_t owner_index = 0;
    std::uintptr_t slot_offset = 0;
    std::size_t target_index = 0;
    std::uintptr_t target_offset = 0;
};
struct Manifest final {
    std::uint32_t version = 1;
    std::string source;
    std::array<std::string, 5> runtime;
    std::vector<std::string> process_args;
    std::vector<std::string> jvm_args;
    std::vector<Artifact> artifacts;
    std::vector<Witness> witnesses;
    std::array<bool, 2> conditional_images{};
    std::vector<std::size_t> modulepath_indices;
    std::vector<std::size_t> classpath_indices;
    std::vector<ConditionalImageEntry> conditional_roles;
    std::vector<std::uint32_t> routes;
    std::vector<BindingEntry> bindings;
    DispatchEntry dispatch{};
    bool has_dispatch = false;
    std::vector<DependencyEntry> dependencies;
};
struct PinnedCorridorPlan final {
    std::string path;
    std::string sha256;
};
struct StartupSnapshot final {
    Binding binding;
    Manifest manifest;
    std::optional<PinnedCorridorPlan> pinned_plan;
};
enum class CaptureDisposition { Absent, Invalid, Ready };
struct CaptureResult final { CaptureDisposition disposition; int error; };
bool valid_live_dir_path(std::string_view path) noexcept;
std::string base64url_encode_canonical(std::string_view input);
CaptureResult capture_startup(
    StartupSnapshot& result,
    std::string_view live_dir = kDefaultLiveDir,
    bool explicit_live_dir = false);
void install_startup_snapshot(StartupSnapshot&& snapshot);
const StartupSnapshot* startup_snapshot() noexcept;
struct FileIdentity final { std::uint64_t device; std::uint64_t inode; };
bool supports_protected_launch(
    const Manifest& manifest,
    std::string_view live_dir = kDefaultLiveDir,
    bool explicit_live_dir = false);
bool artifact_size_allowed(std::int64_t size) noexcept;
bool verify_artifacts(const Manifest& manifest, std::vector<FileIdentity>& identities);
bool parse_manifest(std::string_view bytes, Manifest& result);
// Results are assigned only after the complete canonical input is valid.
bool parse_binding(
    std::string_view bytes,
    Binding& result,
    std::string_view expected_live_dir = kDefaultLiveDir);
}
