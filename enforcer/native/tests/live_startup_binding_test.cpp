#include "live_startup_binding.hpp"

#include <cstdlib>
#include <iostream>
#include <fstream>
#include <iterator>
#include <string>
#include <utility>

using mazewall::profiler::integrity::parse_binding;
using mazewall::profiler::integrity::Binding;
using mazewall::profiler::integrity::Manifest;
using mazewall::profiler::integrity::parse_manifest;

static void require(bool value) {
    if (!value) { std::cerr << "startup binding parser failure\n"; std::exit(1); }
}

static void test_v2(const char* manifest_path) {
    std::ifstream file(manifest_path);
    require(file.good());
    const std::string valid_v2{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    Manifest m;
    require(parse_manifest(valid_v2, m));
    require(m.version == 2 && m.artifacts.size() == 20 && m.modulepath_indices.size() == 3 && m.classpath_indices.size() == 6 && m.witnesses.size() == 6);
    require(m.routes.size() == 2 && m.conditional_roles.size() == 2 && m.bindings.size() == 2 && m.has_dispatch && m.dependencies.size() == 10);
    using mazewall::profiler::integrity::supports_protected_launch;
    require(supports_protected_launch(m));

    // Binding parser checks
    require(!mazewall::profiler::integrity::artifact_size_allowed(-1));
    require(mazewall::profiler::integrity::artifact_size_allowed(0));
    require(mazewall::profiler::integrity::artifact_size_allowed(std::int64_t{1} << 30));
    require(!mazewall::profiler::integrity::artifact_size_allowed((std::int64_t{1} << 30) + 1));
    const std::string hash(64, 'a');
    require(mazewall::profiler::integrity::base64url_encode_canonical("/etc/mazewall/live/distribution.v1")
            == "L2V0Yy9tYXpld2FsbC9saXZlL2Rpc3RyaWJ1dGlvbi52MQ");
    const std::string valid_binding = "MAZEWALL-BINDING\t1\nMANIFEST\tL2V0Yy9tYXpld2FsbC9saXZlL2Rpc3RyaWJ1dGlvbi52MQ\t" + hash + "\nEND\n";
    Binding binding;
    require(parse_binding(valid_binding, binding));
    require(binding.manifest_sha256 == hash);
    require(binding.manifest_path == "/etc/mazewall/live/distribution.v1");
    require(!parse_binding(valid_binding, binding, "/opt/app/live"));
    const std::string custom_dir = "/opt/app/live";
    const std::string custom_binding =
        "MAZEWALL-BINDING\t1\nMANIFEST\t"
        + mazewall::profiler::integrity::base64url_encode_canonical(custom_dir + "/distribution.v1")
        + "\t" + hash + "\nEND\n";
    require(parse_binding(custom_binding, binding, custom_dir));
    require(binding.manifest_sha256 == hash);
    require(binding.manifest_path == custom_dir + "/distribution.v1");
    require(!parse_binding(custom_binding, binding));
    require(!parse_binding(std::string(16385, 'a'), binding));

    // Explicit live-dir launch check must match agent argument exactly.
    {
        auto m_custom = m;
        const std::string agent_path = m_custom.artifacts[0].path;
        const std::string old_agent_arg = "-agentpath:" + agent_path + "=live-stack=only";
        const std::string new_agent_arg = old_agent_arg + ",live-dir=" + custom_dir;
        for (auto& arg : m_custom.jvm_args) if (arg == old_agent_arg) arg = new_agent_arg;
        for (auto& arg : m_custom.process_args) if (arg == old_agent_arg) arg = new_agent_arg;
        require(supports_protected_launch(m_custom, custom_dir, true));
        require(!supports_protected_launch(m_custom, "/opt/other/live", true));
        require(!supports_protected_launch(m_custom, custom_dir, false));
        require(!supports_protected_launch(m, custom_dir, true));
    }

    // Explicit v1 manifest rejection
    require(!parse_manifest("MAZEWALL-MANIFEST\t1\nPROFILE\tCLOSED_V1\nVARIANT\tONLY\nEND\n", m));
    // Fewer than 10 dependencies rejected
    {
        const auto dep_pos = valid_v2.find("DEPENDENCY\t9\t");
        require(dep_pos != std::string::npos);
        const auto dep_end = valid_v2.find('\n', dep_pos);
        auto short_deps = valid_v2.substr(0, dep_pos) + valid_v2.substr(dep_end + 1);
        Manifest unchanged = m;
        require(!parse_manifest(short_deps, unchanged));
    }
    // Duplicate libnio slot offset (< 4 distinct libnio slots) rejected
    {
        auto dup_nio = valid_v2;
        const auto pos = dup_nio.find("DEPENDENCY\t1\tlibnio\t0x16100");
        require(pos != std::string::npos);
        dup_nio.replace(pos, std::string_view("DEPENDENCY\t1\tlibnio\t0x16100").size(), "DEPENDENCY\t1\tlibnio\t0x15ee0");
        Manifest unchanged = m;
        require(!parse_manifest(dup_nio, unchanged));
    }
    // Duplicate libjvm slot offset (< 6 distinct libjvm slots) rejected
    {
        auto dup_jvm = valid_v2;
        const auto pos = dup_jvm.find("DEPENDENCY\t5\tlibjvm\t0x178cb08");
        require(pos != std::string::npos);
        dup_jvm.replace(pos, std::string_view("DEPENDENCY\t5\tlibjvm\t0x178cb08").size(), "DEPENDENCY\t5\tlibjvm\t0x178cad0");
        Manifest unchanged = m;
        require(!parse_manifest(dup_jvm, unchanged));
    }

    // Optional flags allowed (e.g., -Xlog, -XX:ErrorFile, -Xms)
    auto with_opt = m;
    with_opt.jvm_args.insert(with_opt.jvm_args.begin(), "-Xlog:class+load=info:file=/tmp/class.log");
    with_opt.process_args.insert(with_opt.process_args.begin() + 1, "-Xlog:class+load=info:file=/tmp/class.log");
    require(supports_protected_launch(with_opt));

    // Disallowed JVM arg rejected
    auto bad_arg = m;
    bad_arg.jvm_args.insert(bad_arg.jvm_args.begin(), "-Dfoo=bar");
    bad_arg.process_args.insert(bad_arg.process_args.begin() + 1, "-Dfoo=bar");
    require(!supports_protected_launch(bad_arg));

    // Duplicate mandatory flag rejected
    auto dup_arg = m;
    dup_arg.jvm_args.insert(dup_arg.jvm_args.begin(), "-Xshare:off");
    dup_arg.process_args.insert(dup_arg.process_args.begin() + 1, "-Xshare:off");
    require(!supports_protected_launch(dup_arg));

    // Missing mandatory flag rejected
    auto missing_arg = m;
    missing_arg.jvm_args.erase(missing_arg.jvm_args.begin());
    missing_arg.process_args.erase(missing_arg.process_args.begin() + 1);
    require(!supports_protected_launch(missing_arg));

    // Bad -Xmx unit rejected
    auto bad_heap = m;
    bad_heap.jvm_args[9] = "-Xmx512x";
    bad_heap.process_args[10] = "-Xmx512x";
    require(!supports_protected_launch(bad_heap));

    // Modular launch checks: reject unsafe native access, ALL-MODULE-PATH, missing enforcer, ALL-UNNAMED add-opens, duplicate add-modules, module-path mismatch
    for (const std::string& rejected : {
            std::string("--enable-native-access=ALL-UNNAMED"),
            std::string("--illegal-native-access=warn"),
            std::string("--sun-misc-unsafe-memory-access=allow"),
            std::string("--add-modules=ALL-MODULE-PATH"),
            std::string("--add-modules=java.base"),
            std::string("--add-modules=io.mazewall.enforcer"),
            std::string("--add-opens=java.base/sun.nio.fs=ALL-UNNAMED"),
            std::string("--module-path=/fixture/other.jar")}) {
        auto m_bad = m;
        m_bad.jvm_args.insert(m_bad.jvm_args.begin(), rejected);
        m_bad.process_args.insert(m_bad.process_args.begin() + 1, rejected);
        require(!supports_protected_launch(m_bad));
    }
    {
        auto m_opens = m;
        m_opens.jvm_args.insert(m_opens.jvm_args.begin(), "--add-opens=java.base/sun.nio.fs=io.mazewall.enforcer");
        m_opens.process_args.insert(m_opens.process_args.begin() + 1, "--add-opens=java.base/sun.nio.fs=io.mazewall.enforcer");
        require(supports_protected_launch(m_opens));
    }

    // Expanded safe production flags accepted
    {
        auto m_prod = m;
        const std::vector<std::string> extra_ok{
            "-XX:+UseG1GC",
            "-XX:+UseZGC",
            "-XX:+AlwaysPreTouch",
            "-XX:+ExitOnOutOfMemoryError",
            "-XX:MaxMetaspaceSize=256m",
            "-XX:MaxDirectMemorySize=128m",
            "-XX:MaxRAMPercentage=75.0",
            "-XX:InitialRAMPercentage=25.5",
            "-XX:MaxGCPauseMillis=100",
            "-XX:ActiveProcessorCount=4",
            "-Xss512k",
            "-Xlog:gc*=info",
            "-Xlog:gc+heap=info:stdout:time,level,tags",
            "-Xlog:safepoint=warning:stderr:uptime,pid,tags",
            "-Dapp.env=prod",
            "-Dapp.service.name=billing-v2",
        };
        m_prod.jvm_args.insert(m_prod.jvm_args.begin(), extra_ok.begin(), extra_ok.end());
        m_prod.process_args.insert(m_prod.process_args.begin() + 1, extra_ok.begin(), extra_ok.end());
        require(supports_protected_launch(m_prod));
    }

    // Forbidden -XX, -Xlog, and -D flags rejected
    for (const std::string& rejected : {
            std::string("-XX:OnOutOfMemoryError=id"),
            std::string("-XX:OnError=/bin/sh"),
            std::string("-XX:+HeapDumpOnOutOfMemoryError"),
            std::string("-XX:+UnlockDiagnosticVMOptions"),
            std::string("-XX:Flags=/tmp/flags"),
            std::string("-XX:MaxRAMPercentage=101"),
            std::string("-XX:MaxRAMPercentage=0"),
            std::string("-XX:MaxGCPauseMillis=0"),
            std::string("-Xlog:gc*:file=/tmp/gc.log"),
            std::string("-Xlog:gc*:stdout:time:filesize=1m"),
            std::string("-Xlog:gc*=bogus"),
            std::string("-Xlog:class+load=info:file=/tmp/log:extra"),
            std::string("-Dfoo=bar"),
            std::string("-Djava.security.policy=/tmp/p"),
            std::string("-Djavax.net.ssl.trustStore=/tmp/t"),
            std::string("-Dmazewall.mode=off"),
            std::string("-Dapp.=x"),
            std::string("-Dapp..x=1"),
            std::string("-Dapp.bad key=1")}) {
        auto m_bad = m;
        m_bad.jvm_args.insert(m_bad.jvm_args.begin(), rejected);
        m_bad.process_args.insert(m_bad.process_args.begin() + 1, rejected);
        require(!supports_protected_launch(m_bad));
    }

    // Duplicate -Dapp.env rejected
    {
        auto m_dup_prop = m;
        m_dup_prop.jvm_args.insert(m_dup_prop.jvm_args.begin(), "-Dapp.env=prod");
        m_dup_prop.jvm_args.insert(m_dup_prop.jvm_args.begin(), "-Dapp.env=staging");
        m_dup_prop.process_args.insert(m_dup_prop.process_args.begin() + 1, "-Dapp.env=prod");
        m_dup_prop.process_args.insert(m_dup_prop.process_args.begin() + 1, "-Dapp.env=staging");
        require(!supports_protected_launch(m_dup_prop));
    }

    // >4 console -Xlog entries rejected
    {
        auto m_many_xlog = m;
        const std::vector<std::string> five_xlogs{
            "-Xlog:gc=info:stdout",
            "-Xlog:safepoint=info:stdout",
            "-Xlog:os=info:stdout",
            "-Xlog:threads=info:stdout",
            "-Xlog:modules=info:stdout",
        };
        m_many_xlog.jvm_args.insert(m_many_xlog.jvm_args.begin(), five_xlogs.begin(), five_xlogs.end());
        m_many_xlog.process_args.insert(m_many_xlog.process_args.begin() + 1, five_xlogs.begin(), five_xlogs.end());
        require(!supports_protected_launch(m_many_xlog));
    }

    // Parser negative matrix
    for (const auto& edit : {
            std::pair{"PROFILE\tCLOSED_V1", "PROFILE\tOPEN"},
            std::pair{"VARIANT\tONLY", "VARIANT\tSHARED"},
            std::pair{"CONDITIONAL\t1\tlibsimdsort\tlibsimdsort.so\tabsent", "CONDITIONAL\t1\tlibsimdsort\tlibsimdsort.so\tmaybe"},
            std::pair{"CONDITIONAL\t1\tlibsimdsort\tlibsimdsort.so\tabsent", "CONDITIONAL\t1\tlibsimdsort\tbad/soname\tabsent"},
            std::pair{"BINDING\t0\t1\tlibnio\t0xe950", "BINDING\t0\t2\tlibnio\t0xe950"},
            std::pair{"BINDING\t0\t1\tlibnio\t0xe950", "BINDING\t0\t1\tlibnio\t0x0e95"},
            std::pair{"DISPATCH\t0\tjni\tlibjvm\t0x178caa0", "DISPATCH\t0\tjni\tlibjvm\t0x1795fa0"},
            std::pair{"DEPENDENCY\t0\tlibnio\t0x15ee0\tlibc\t0x127990", "DEPENDENCY\t0\tlibsimdsort\t0x15ee0\tlibc\t0x127990"},
            std::pair{"CLASSPATH\t5\tapp_jar", "CLASSPATH\t5\thelper"},
            std::pair{"CLASSPATH\t5\tapp_jar", "CLASSPATH\t5\tkotlin_stdlib"},
            std::pair{"CLASSPATH\t5\tapp_jar", "CLASSPATH\t5\trelease"}}) {
        auto altered = valid_v2;
        const auto offset = altered.find(edit.first);
        require(offset != std::string::npos);
        altered.replace(offset, std::string_view(edit.first).size(), edit.second);
        Manifest unchanged = m;
        require(!parse_manifest(altered, unchanged));
        require(unchanged.artifacts.size() == 20 && unchanged.version == 2);
    }

    // Missing core witness rejected
    const auto witness_line = valid_v2.find("WITNESS\t0\t");
    require(witness_line != std::string::npos);
    const auto witness_end = valid_v2.find('\n', witness_line);
    auto no_core_witness = valid_v2.substr(0, witness_line) + valid_v2.substr(witness_end + 1);
    require(!parse_manifest(no_core_witness, m));

    // Verify absent conditional skipped in verify_artifacts_v2 (returns true when skipped? No, real files absent in fixture, so just confirm v1 untouched)
    require(!parse_manifest("MAZEWALL-MANIFEST\t3\nEND\n", m));
}

int main(int argc, char** argv) {
    require(argc == 2 || argc == 3);
    if (argc == 3 && std::string_view(argv[2]) == "--v2") {
        test_v2(argv[1]);
        return 0;
    }
    require(!mazewall::profiler::integrity::artifact_size_allowed(-1));
    require(mazewall::profiler::integrity::artifact_size_allowed(0));
    require(mazewall::profiler::integrity::artifact_size_allowed(std::int64_t{1} << 30));
    require(!mazewall::profiler::integrity::artifact_size_allowed((std::int64_t{1} << 30) + 1));
    mazewall::profiler::integrity::StartupSnapshot empty_snapshot;
    const auto capture = mazewall::profiler::integrity::capture_startup(empty_snapshot);
    require(capture.disposition == mazewall::profiler::integrity::CaptureDisposition::Absent);
    const std::string hash(64, 'a');
    const std::string valid = "MAZEWALL-BINDING\t1\nMANIFEST\tL2V0Yy9tYXpld2FsbC9saXZlL2Rpc3RyaWJ1dGlvbi52MQ\t" + hash + "\nEND\n";
    Binding binding;
    require(parse_binding(valid, binding));
    require(binding.manifest_sha256 == hash);
    for (const auto& invalid : {std::string{}, valid + "x", valid.substr(0, valid.size() - 1),
            std::string("MAZEWALL-BINDING\t2\n") + valid.substr(valid.find('\n') + 1),
            std::string("MAZEWALL-BINDING\t1\nMANIFEST\tL2V0Yw\t") + hash + "\nEND\n",
            std::string("MAZEWALL-BINDING\t1\nMANIFEST\tL2V0Yy9tYXpld2FsbC9saXZlL2Rpc3RyaWJ1dGlvbi52MQ\t") + std::string(64, 'A') + "\nEND\n"}) {
        require(!parse_binding(invalid, binding));
    }
    require(!parse_binding(std::string(16385, 'a'), binding));
    std::ifstream file(argv[1]);
    require(file.good());
    const std::string valid_manifest{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    Manifest manifest;
    require(parse_manifest(valid_manifest, manifest));
    require(manifest.artifacts.size() == 30 && manifest.witnesses.size() == 12);
    require(manifest.conditional_images[0] && !manifest.conditional_images[1]);
    using mazewall::profiler::integrity::supports_protected_launch;
    require(supports_protected_launch(manifest));
    auto unsafe = manifest;
    unsafe.jvm_args.insert(unsafe.jvm_args.begin(), "-javaagent:/tmp/extra.jar");
    unsafe.process_args.insert(unsafe.process_args.begin() + 1, "-javaagent:/tmp/extra.jar");
    require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.jvm_args[0] = "-Xlog:class+load=info:file=/tmp/log:extra";
    unsafe.process_args[1] = unsafe.jvm_args[0]; require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.process_args.back() = "@argument-file"; require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.process_args.resize(128, "argument"); require(supports_protected_launch(unsafe));
    unsafe.process_args.push_back("argument"); require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.artifacts[23].path += ":/other"; require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.artifacts[23].path += "/*"; require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.process_args[10] = "-classpath"; require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.process_args[12] = "bad..Main"; require(!supports_protected_launch(unsafe));
    unsafe = manifest; unsafe.artifacts[0].path += "=suffix";
    unsafe.jvm_args[8] = "-agentpath:" + unsafe.artifacts[0].path + "=live-stack=only";
    unsafe.process_args[9] = unsafe.jvm_args[8]; require(!supports_protected_launch(unsafe));
    require(!parse_manifest(valid_manifest + "x", manifest));
    require(manifest.artifacts.size() == 30);
    for (const auto& edit : {std::pair{"PROFILE\tCLOSED_V1", "PROFILE\tOPEN"},
            std::pair{"ROUTE\t1\t257", "ROUTE\t1\t2"},
            std::pair{"CONDITIONAL\t0\tlibzip\tpresent", "CONDITIONAL\t0\tlibzip\tunknown"},
            std::pair{"BINDING\t0\t1\tlibnio\t0xe950", "BINDING\t0\t2\tlibnio\t0xe950"},
            std::pair{"DEPENDENCY\t0\tlibnio\t0x15ee0", "DEPENDENCY\t0\tlibnio\t0x15ee1"},
            std::pair{"CLASSPATH\t0\thelper", "CLASSPATH\t1\thelper"},
            std::pair{"SOURCE\tdGVzdC1zb3VyY2U", "SOURCE\tdGVzdC1zb3VyY2U="}}) {
        auto altered = valid_manifest;
        const auto offset = altered.find(edit.first);
        require(offset != std::string::npos);
        altered.replace(offset, std::string_view(edit.first).size(), edit.second);
        require(!parse_manifest(altered, manifest));
        require(manifest.artifacts.size() == 30);
    }
    require(!parse_manifest("", manifest));
    require(!parse_manifest("MAZEWALL-MANIFEST\t1\nPROFILE\tCLOSED_V1\nVARIANT\tONLY\nEND\n", manifest));
    require(!parse_manifest(std::string(1048577, 'x'), manifest));
    {
        auto scaled = manifest;
        const std::size_t base_artifacts = scaled.artifacts.size();
        std::string cp = scaled.process_args[scaled.jvm_args.size() + 2];
        for (std::size_t i = 0; i < 110; ++i) {
            const auto role = "dep" + std::to_string(i);
            const auto jar_path = "/opt/deps/dep-" + std::to_string(i) + ".jar";
            scaled.artifacts.push_back(mazewall::profiler::integrity::Artifact{
                mazewall::profiler::integrity::ArtifactRole::ManagedFixture, jar_path, hash, "sha256:" + hash, "test", role, false});
            scaled.classpath_indices.push_back(base_artifacts + i);
            cp.push_back(':');
            cp += jar_path;
        }
        require(scaled.artifacts.size() > 128 && scaled.classpath_indices.size() > 64);
        scaled.process_args[scaled.jvm_args.size() + 2] = cp;
        require(supports_protected_launch(scaled));
        scaled.classpath_indices.resize(513, scaled.classpath_indices.back());
        require(!supports_protected_launch(scaled));
    }
}
