#include "live_startup_binding.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

namespace {
std::string read_all(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
}  // namespace

int main(int argc, char** argv) {
    std::string_view live_dir = mazewall::profiler::integrity::kDefaultLiveDir;
    bool explicit_live_dir = false;
    std::string_view expected_plan_path;
    if (argc < 2) {
        std::cerr << "usage: live_manifest_probe_v2_test <out_dir> [--live-dir <abs>] [--expect-corridor-plan <abs>]\n";
        return 2;
    }
    const std::string out_dir = argv[1];
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--live-dir" && i + 1 < argc) {
            explicit_live_dir = true;
            live_dir = argv[++i];
        } else if (arg == "--expect-corridor-plan" && i + 1 < argc) {
            expected_plan_path = argv[++i];
        } else {
            std::cerr << "unknown or incomplete argument: " << arg << "\n";
            return 2;
        }
    }
    const std::string binding_bytes = read_all(out_dir + "/startup-binding.v1");
    const std::string manifest_bytes = read_all(out_dir + "/distribution.v1");
    if (binding_bytes.empty() || manifest_bytes.empty()) {
        std::cerr << "empty binding or manifest output\n";
        return 1;
    }
    mazewall::profiler::integrity::Binding binding;
    if (!mazewall::profiler::integrity::parse_binding(binding_bytes, binding, live_dir)) {
        std::cerr << "parse_binding failed\n";
        return 1;
    }
    mazewall::profiler::integrity::Manifest manifest;
    if (!mazewall::profiler::integrity::parse_manifest(manifest_bytes, manifest)) {
        std::cerr << "parse_manifest failed\n" << manifest_bytes << "\n";
        return 1;
    }
    if (manifest.version != 2) {
        std::cerr << "expected manifest version 2, got " << manifest.version << "\n";
        return 1;
    }
    if (manifest.modulepath_indices.size() < 2 || manifest.classpath_indices.empty()) {
        std::cerr << "expected >=2 modulepath and >=1 classpath entries\n";
        return 1;
    }
    if (manifest.bindings.size() != 5 || manifest.dependencies.size() < 12) {
        std::cerr << "expected 5 bindings and >=12 dependencies, got bindings="
                  << manifest.bindings.size() << " deps=" << manifest.dependencies.size() << "\n";
        return 1;
    }
    std::size_t libjava_libc_deps = 0;
    for (const auto& dep : manifest.dependencies) {
        if (dep.owner_index < manifest.artifacts.size() && dep.target_index < manifest.artifacts.size()
                && manifest.artifacts[dep.owner_index].role_name == "libjava"
                && manifest.artifacts[dep.target_index].role_name == "libc") {
            ++libjava_libc_deps;
        }
    }
    if (libjava_libc_deps < 2) {
        std::cerr << "expected >=2 libjava->libc dependencies, got " << libjava_libc_deps << "\n";
        return 1;
    }
    if (!expected_plan_path.empty()) {
        bool found = false;
        for (const auto& art : manifest.artifacts) {
            if (art.role_name == "corridor_plan") {
                if (art.is_elf || art.path != expected_plan_path || art.sha256.size() != 64) {
                    std::cerr << "invalid corridor_plan artifact row\n";
                    return 1;
                }
                found = true;
            }
        }
        if (!found) {
            std::cerr << "missing expected corridor_plan artifact row\n";
            return 1;
        }
    }
    if (!mazewall::profiler::integrity::supports_protected_launch(manifest, live_dir, explicit_live_dir)) {
        std::cerr << "supports_protected_launch failed\n";
        return 1;
    }
    std::vector<mazewall::profiler::integrity::FileIdentity> measured;
    if (!mazewall::profiler::integrity::verify_artifacts(manifest, measured)) {
        std::cerr << "verify_artifacts failed\n";
        return 1;
    }
    std::cout << "live_manifest_probe_v2_test OK: artifacts=" << manifest.artifacts.size()
              << " witnesses=" << manifest.witnesses.size()
              << " deps=" << manifest.dependencies.size() << "\n";
    return 0;
}
