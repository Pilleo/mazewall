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
    if (argc != 2 && !(argc == 4 && std::string_view(argv[2]) == "--live-dir")) {
        std::cerr << "usage: live_manifest_probe_v2_test <out_dir> [--live-dir <abs>]\n";
        return 2;
    }
    const std::string out_dir = argv[1];
    const bool explicit_live_dir = argc == 4;
    const std::string_view live_dir = explicit_live_dir ? std::string_view(argv[3]) : mazewall::profiler::integrity::kDefaultLiveDir;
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
