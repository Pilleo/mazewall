package dev.mazewall.build;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class KernelEnvironmentFingerprintTest {
    @TempDir
    Path tempDir;

    @Test
    void equivalentContainersWithEphemeralIdsProduceIdenticalFingerprints() throws IOException {
        Path containerA = tempDir.resolve("container-a");
        Path containerB = tempDir.resolve("container-b");
        populateFixture(containerA, "12345\t1", "0::/user.slice/libpod-aaaa.scope\n", "0 1001 1\n1 100000 65536\n");
        populateFixture(containerB, "98765\t42", "0::/user.slice/libpod-bbbb.scope\n", "0 1001 1\n1 200000 65536\n");
        Files.createDirectories(containerA.resolve("run"));
        Files.writeString(containerA.resolve("run/.containerenv"), "id=aaaa\n");
        Files.createDirectories(containerB.resolve("run"));
        Files.writeString(containerB.resolve("run/.containerenv"), "id=bbbb\n");

        Map<String, String> env = Map.of(
            "MAZEWALL_IN_CONTAINER", "true",
            "MAZEWALL_CONTAINER_ENGINE", "podman"
        );
        String fpA = KernelEnvironmentFingerprint.collect(containerA, env, "amd64");
        String fpB = KernelEnvironmentFingerprint.collect(containerB, env, "amd64");

        assertEquals(fpA, fpB);
        assertTrue(fpA.contains("pidns:depth=2\n"));
        assertTrue(fpA.contains("userns:mode=mapped:2\n"));
        assertTrue(fpA.contains("cgroup:nested=true\n"));
        assertTrue(fpA.contains("marker:/run/.containerenv=true\n"));
        assertFalse(fpA.contains("12345"));
        assertFalse(fpA.contains("libpod-aaaa"));
    }

    @Test
    void kernelCapabilityNamespaceAndContainerChangesProduceDistinctFingerprints() throws IOException {
        Path base = tempDir.resolve("base");
        populateFixture(base, "12345\t1", "0::/user.slice/libpod-aaaa.scope\n", "0 1001 1\n1 100000 65536\n");
        Map<String, String> baseEnv = Map.of("MAZEWALL_IN_CONTAINER", "true");
        String baseline = KernelEnvironmentFingerprint.collect(base, baseEnv, "amd64");

        // Host vs container
        assertNotEquals(baseline, KernelEnvironmentFingerprint.collect(base, Map.of(), "amd64"));
        // os.arch change
        assertNotEquals(baseline, KernelEnvironmentFingerprint.collect(base, baseEnv, "aarch64"));

        // .dockerenv toggle
        Path withDockerEnv = copyTree(base, tempDir.resolve("dockerenv"));
        Files.writeString(withDockerEnv.resolve(".dockerenv"), "");
        assertNotEquals(baseline, KernelEnvironmentFingerprint.collect(withDockerEnv, baseEnv, "amd64"));

        // osrelease change
        Path diffKernel = copyTree(base, tempDir.resolve("kernel"));
        Files.writeString(diffKernel.resolve("proc/sys/kernel/osrelease"), "6.12.0-other\n");
        assertNotEquals(baseline, KernelEnvironmentFingerprint.collect(diffKernel, baseEnv, "amd64"));

        // Capability, Seccomp_filters, x86_Thread_features, and NSpid depth changes
        for (String replacement : new String[] {
            "CapEff:\t0000000000000001\n",
            "CapInh:\t0000000000000001\n",
            "CapAmb:\t0000000000000001\n",
            "Seccomp_filters:\t2\n",
            "x86_Thread_features:\t\n",
            "NSpid:\t12345\n"
        }) {
            String key = replacement.substring(0, replacement.indexOf(':') + 1);
            Path modified = copyTree(base, tempDir.resolve("status-" + key.replace(":", "")));
            String updatedStatus = Files.readString(modified.resolve("proc/self/status"))
                .replaceFirst("(?m)^" + key + ".*\\n", replacement);
            Files.writeString(modified.resolve("proc/self/status"), updatedStatus);
            assertNotEquals(baseline, KernelEnvironmentFingerprint.collect(modified, baseEnv, "amd64"), key);
        }

        // Initial uid_map vs mapped
        Path initialUserNs = copyTree(base, tempDir.resolve("init-userns"));
        Files.writeString(initialUserNs.resolve("proc/self/uid_map"), "         0          0 4294967295\n");
        String initFp = KernelEnvironmentFingerprint.collect(initialUserNs, baseEnv, "amd64");
        assertTrue(initFp.contains("userns:mode=initial\n"));
        assertNotEquals(baseline, initFp);

        // Non-nested cgroup vs nested
        Path rootCgroup = copyTree(base, tempDir.resolve("root-cgroup"));
        Files.writeString(rootCgroup.resolve("proc/self/cgroup"), "0::/\n");
        String rootCgroupFp = KernelEnvironmentFingerprint.collect(rootCgroup, baseEnv, "amd64");
        assertTrue(rootCgroupFp.contains("cgroup:nested=false\n"));
        assertNotEquals(baseline, rootCgroupFp);

        // cgroup controllers change
        Path diffControllers = copyTree(base, tempDir.resolve("controllers"));
        Files.writeString(diffControllers.resolve("sys/fs/cgroup/cgroup.controllers"), "cpu memory\n");
        assertNotEquals(baseline, KernelEnvironmentFingerprint.collect(diffControllers, baseEnv, "amd64"));

        // /etc/os-release change
        Path diffOsRelease = copyTree(base, tempDir.resolve("os-release"));
        Files.writeString(diffOsRelease.resolve("etc/os-release"), "ID=ubuntu\nVERSION_ID=\"26.04\"\n");
        assertNotEquals(
            baseline,
            KernelEnvironmentFingerprint.collect(diffOsRelease, baseEnv, "amd64", "25+36")
        );

        // java.vm.version change
        String jvmBaseline = KernelEnvironmentFingerprint.collect(base, baseEnv, "amd64", "25.0.1+8");
        assertNotEquals(
            jvmBaseline,
            KernelEnvironmentFingerprint.collect(base, baseEnv, "amd64", "25.0.2+10")
        );

        // MAZEWALL_CONTAINER_IMAGE_ID change
        Map<String, String> imageEnvA = Map.of("MAZEWALL_IN_CONTAINER", "true", "MAZEWALL_CONTAINER_IMAGE_ID", "sha256:aaa");
        Map<String, String> imageEnvB = Map.of("MAZEWALL_IN_CONTAINER", "true", "MAZEWALL_CONTAINER_IMAGE_ID", "sha256:bbb");
        assertNotEquals(
            KernelEnvironmentFingerprint.collect(base, imageEnvA, "amd64", "25.0.1+8"),
            KernelEnvironmentFingerprint.collect(base, imageEnvB, "amd64", "25.0.1+8")
        );
    }

    @Test
    void missingFilesEmitAbsentMarkersCleanly() throws IOException {
        Path emptyRoot = tempDir.resolve("empty");
        Files.createDirectories(emptyRoot);
        String fp = KernelEnvironmentFingerprint.collect(emptyRoot, Map.of(), null, null);
        assertTrue(fp.contains("arch=<unknown>\n"));
        assertTrue(fp.contains("jvm:vm.version=<unknown>\n"));
        assertTrue(fp.contains("file:/etc/os-release=<absent>\n"));
        assertTrue(fp.contains("env:MAZEWALL_CONTAINER_IMAGE_ID=<absent>\n"));
        assertTrue(fp.contains("file:/proc/sys/kernel/osrelease=<absent>\n"));
        assertTrue(fp.contains("status:CapEff:=<absent>\n"));
        assertTrue(fp.contains("pidns:depth=<absent>\n"));
        assertTrue(fp.contains("userns:mode=<absent>\n"));
        assertTrue(fp.contains("cgroup:nested=<absent>\n"));
    }

    private static void populateFixture(Path root, String nsPid, String cgroup, String uidMap) throws IOException {
        writeFile(root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
        writeFile(root, "proc/sys/kernel/osrelease", "6.8.0-generic\n");
        writeFile(root, "proc/sys/kernel/version", "#1 SMP\n");
        writeFile(root, "proc/sys/kernel/yama/ptrace_scope", "1\n");
        writeFile(root, "sys/kernel/security/lsm", "lockdown,capability,landlock,yama,apparmor\n");
        writeFile(root, "sys/fs/cgroup/cgroup.controllers", "cpu memory pids\n");
        writeFile(root, "proc/sys/kernel/unprivileged_userns_clone", "1\n");
        writeFile(root, "proc/sys/kernel/apparmor_restrict_unprivileged_userns", "0\n");
        writeFile(root, "proc/sys/kernel/unprivileged_bpf_disabled", "2\n");
        writeFile(root, "proc/sys/kernel/perf_event_paranoid", "2\n");
        writeFile(root, "proc/self/status", String.join("\n",
            "Uid:\t1000\t1000\t1000\t1000",
            "Gid:\t1000\t1000\t1000\t1000",
            "CapEff:\t000001ffffffffff",
            "CapPrm:\t000001ffffffffff",
            "CapBnd:\t000001ffffffffff",
            "CapInh:\t0000000000000000",
            "CapAmb:\t0000000000000000",
            "NoNewPrivs:\t0",
            "Seccomp:\t2",
            "Seccomp_filters:\t1",
            "x86_Thread_features:\tshstk",
            "NSpid:\t" + nsPid,
            ""
        ));
        writeFile(root, "proc/self/uid_map", uidMap);
        writeFile(root, "proc/self/cgroup", cgroup);
    }

    private static void writeFile(Path root, String rel, String content) throws IOException {
        Path target = root.resolve(rel);
        Files.createDirectories(target.getParent());
        Files.writeString(target, content);
    }

    private static Path copyTree(Path source, Path dest) throws IOException {
        try (var stream = Files.walk(source)) {
            for (Path p : stream.toList()) {
                Path target = dest.resolve(source.relativize(p));
                if (Files.isDirectory(p)) {
                    Files.createDirectories(target);
                } else {
                    Files.copy(p, target);
                }
            }
        }
        return dest;
    }
}