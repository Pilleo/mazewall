package dev.mazewall.build;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.gradle.api.provider.ValueSource;
import org.gradle.api.provider.ValueSourceParameters;

/**
 * Deterministic fingerprint of kernel, capability, CET, semantic container/namespace, and
 * endpoint state. Used as an input property for kernel integration tasks so identical host or
 * container environments can hit the build cache across invocations while capability, kernel,
 * userns/PID-depth, or container-boundary changes invalidate it.
 */
public abstract class KernelEnvironmentFingerprint implements ValueSource<String, ValueSourceParameters.None> {
    static final List<String> KERNEL_FILES = List.of(
        "/proc/sys/kernel/osrelease",
        "/proc/sys/kernel/version",
        "/proc/sys/kernel/yama/ptrace_scope",
        "/sys/kernel/security/lsm",
        "/sys/fs/cgroup/cgroup.controllers",
        "/proc/sys/kernel/unprivileged_userns_clone",
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
        "/proc/sys/kernel/unprivileged_bpf_disabled",
        "/proc/sys/kernel/perf_event_paranoid"
    );

    private static final List<String> STATUS_PREFIXES = List.of(
        "Uid:",
        "Gid:",
        "CapEff:",
        "CapPrm:",
        "CapBnd:",
        "CapInh:",
        "CapAmb:",
        "NoNewPrivs:",
        "Seccomp:",
        "Seccomp_filters:",
        "x86_Thread_features:"
    );

    private static final List<String> ENV_VARS = List.of(
        "MAZEWALL_IN_CONTAINER",
        "MAZEWALL_CONTAINER_ENGINE",
        "MAZEWALL_CONTAINER_URI",
        "MAZEWALL_CONTAINER_IMAGE_ID",
        "DOCKER_HOST",
        "CONTAINER_HOST",
        "MAZEWALL_DOCKER_HOST",
        "TIER_E_CONTAINER_ENGINE"
    );

    @Override
    public String obtain() {
        return collect(
            Path.of("/"),
            System.getenv(),
            System.getProperty("os.arch", "<unknown>"),
            System.getProperty("java.vm.version", "<unknown>")
        );
    }

    static String collect(Path root, Map<String, String> env, String osArch) {
        return collect(root, env, osArch, "<unknown>");
    }

    static String collect(Path root, Map<String, String> env, String osArch, String javaVmVersion) {
        var out = new StringBuilder();
        out.append("arch=").append(osArch == null || osArch.isBlank() ? "<unknown>" : osArch.trim()).append('\n');
        out.append("jvm:vm.version=")
            .append(javaVmVersion == null || javaVmVersion.isBlank() ? "<unknown>" : javaVmVersion.trim())
            .append('\n');
        out.append("file:/etc/os-release=").append(readTrimmed(resolveAbsolute(root, "/etc/os-release"))).append('\n');
        for (String path : KERNEL_FILES) {
            out.append("file:").append(path).append('=').append(readTrimmed(resolveAbsolute(root, path))).append('\n');
        }
        appendStatusLines(out, root.resolve("proc/self/status"));
        out.append("userns:mode=").append(readUserNsMode(root.resolve("proc/self/uid_map"))).append('\n');
        out.append("cgroup:nested=").append(readCgroupNested(root.resolve("proc/self/cgroup"))).append('\n');
        out.append("marker:/.dockerenv=").append(Files.exists(root.resolve(".dockerenv"))).append('\n');
        out.append("marker:/run/.containerenv=").append(Files.exists(root.resolve("run/.containerenv"))).append('\n');
        out.append("sock:/var/run/docker.sock=").append(Files.exists(root.resolve("var/run/docker.sock"))).append('\n');
        String runtimeDir = env.get("XDG_RUNTIME_DIR");
        boolean hasRuntimeDir = runtimeDir != null && !runtimeDir.isBlank();
        out.append("sock:$XDG_RUNTIME_DIR/podman/podman.sock=")
            .append(hasRuntimeDir && Files.exists(Path.of(runtimeDir, "podman/podman.sock")))
            .append('\n');
        out.append("sock:$XDG_RUNTIME_DIR/docker.sock=")
            .append(hasRuntimeDir && Files.exists(Path.of(runtimeDir, "docker.sock")))
            .append('\n');
        for (String name : ENV_VARS) {
            String value = env.get(name);
            out.append("env:").append(name).append('=').append(value == null ? "<absent>" : value.trim()).append('\n');
        }
        return out.toString();
    }

    private static Path resolveAbsolute(Path root, String absolutePath) {
        String relative = absolutePath.startsWith("/") ? absolutePath.substring(1) : absolutePath;
        return root.resolve(relative);
    }

    private static String readTrimmed(Path path) {
        try {
            return Files.readString(path).trim();
        } catch (NoSuchFileException ignored) {
            return "<absent>";
        } catch (IOException error) {
            return "<error:" + error.getClass().getSimpleName() + ">";
        }
    }

    private static String readUserNsMode(Path uidMapPath) {
        List<String> lines;
        try {
            lines = Files.readAllLines(uidMapPath);
        } catch (NoSuchFileException ignored) {
            return "<absent>";
        } catch (IOException error) {
            return "<error:" + error.getClass().getSimpleName() + ">";
        }
        List<String> normalized = lines.stream()
            .map(line -> line.trim().replaceAll("\\s+", " "))
            .filter(line -> !line.isEmpty())
            .toList();
        if (normalized.size() == 1 && "0 0 4294967295".equals(normalized.getFirst())) {
            return "initial";
        }
        return "mapped:" + normalized.size();
    }

    private static String readCgroupNested(Path cgroupPath) {
        List<String> lines;
        try {
            lines = Files.readAllLines(cgroupPath);
        } catch (NoSuchFileException ignored) {
            return "<absent>";
        } catch (IOException error) {
            return "<error:" + error.getClass().getSimpleName() + ">";
        }
        boolean nested = lines.stream()
            .map(String::trim)
            .anyMatch(line -> line.startsWith("0::/") && !"0::/".equals(line));
        return Boolean.toString(nested);
    }

    private static void appendStatusLines(StringBuilder out, Path statusPath) {
        List<String> lines;
        try {
            lines = Files.readAllLines(statusPath);
        } catch (NoSuchFileException ignored) {
            for (String prefix : STATUS_PREFIXES) {
                out.append("status:").append(prefix).append("=<absent>\n");
            }
            out.append("pidns:depth=<absent>\n");
            return;
        } catch (IOException error) {
            String marker = "<error:" + error.getClass().getSimpleName() + ">";
            for (String prefix : STATUS_PREFIXES) {
                out.append("status:").append(prefix).append('=').append(marker).append('\n');
            }
            out.append("pidns:depth=").append(marker).append('\n');
            return;
        }
        for (String prefix : STATUS_PREFIXES) {
            String value = lines.stream()
                .filter(line -> line.startsWith(prefix))
                .findFirst()
                .map(line -> line.substring(prefix.length()).trim())
                .orElse("<absent>");
            out.append("status:").append(prefix).append('=').append(value).append('\n');
        }
        // Only record namespace depth (never raw live PIDs) so containerized reruns stay cacheable.
        String pidDepth = lines.stream()
            .filter(line -> line.startsWith("NSpid:"))
            .findFirst()
            .map(line -> line.substring("NSpid:".length()).trim())
            .filter(value -> !value.isEmpty())
            .map(value -> Integer.toString(value.split("\\s+").length))
            .orElse("<absent>");
        out.append("pidns:depth=").append(pidDepth).append('\n');
    }
}
