package io.mazewall.build;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;
import org.gradle.api.provider.ValueSource;
import org.gradle.api.provider.ValueSourceParameters;

/**
 * Deterministic fingerprint of kernel, namespace, capability, and container-endpoint state.
 * Used as an input property for kernel integration tasks so identical host state can be reused
 * locally while host vs container namespaces and capability/kernel changes always re-execute.
 */
public abstract class KernelEnvironmentFingerprint implements ValueSource<String, ValueSourceParameters.None> {
    private static final List<String> KERNEL_FILES = List.of(
        "/proc/sys/kernel/osrelease",
        "/proc/sys/kernel/version",
        "/proc/sys/kernel/yama/ptrace_scope",
        "/sys/kernel/security/lsm",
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
        "NoNewPrivs:",
        "Seccomp:"
    );

    private static final List<String> NAMESPACES = List.of(
        "/proc/self/ns/mnt",
        "/proc/self/ns/user",
        "/proc/self/ns/pid"
    );

    private static final List<String> ENV_VARS = List.of(
        "DOCKER_HOST",
        "CONTAINER_HOST",
        "MAZEWALL_DOCKER_HOST",
        "TIER_E_CONTAINER_ENGINE"
    );

    @Override
    public String obtain() {
        var out = new StringBuilder();
        for (String path : KERNEL_FILES) {
            out.append("file:").append(path).append('=').append(readTrimmed(Path.of(path))).append('\n');
        }
        appendStatusLines(out, Path.of("/proc/self/status"));
        for (String ns : NAMESPACES) {
            out.append("ns:").append(ns).append('=').append(readLinkTarget(Path.of(ns))).append('\n');
        }
        out.append("sock:/var/run/docker.sock=").append(Files.exists(Path.of("/var/run/docker.sock"))).append('\n');
        String runtimeDir = System.getenv("XDG_RUNTIME_DIR");
        boolean hasRuntimeDir = runtimeDir != null && !runtimeDir.isBlank();
        out.append("sock:$XDG_RUNTIME_DIR/podman/podman.sock=")
            .append(hasRuntimeDir && Files.exists(Path.of(runtimeDir, "podman/podman.sock")))
            .append('\n');
        out.append("sock:$XDG_RUNTIME_DIR/docker.sock=")
            .append(hasRuntimeDir && Files.exists(Path.of(runtimeDir, "docker.sock")))
            .append('\n');
        for (String name : ENV_VARS) {
            String value = System.getenv(name);
            out.append("env:").append(name).append('=').append(value == null ? "<absent>" : value.trim()).append('\n');
        }
        return out.toString();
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

    private static String readLinkTarget(Path path) {
        try {
            return Files.readSymbolicLink(path).toString().trim();
        } catch (NoSuchFileException ignored) {
            return "<absent>";
        } catch (IOException error) {
            return "<error:" + error.getClass().getSimpleName() + ">";
        }
    }

    private static void appendStatusLines(StringBuilder out, Path statusPath) {
        List<String> lines;
        try {
            lines = Files.readAllLines(statusPath);
        } catch (NoSuchFileException ignored) {
            for (String prefix : STATUS_PREFIXES) {
                out.append("status:").append(prefix).append("=<absent>\n");
            }
            return;
        } catch (IOException error) {
            String marker = "<error:" + error.getClass().getSimpleName() + ">";
            for (String prefix : STATUS_PREFIXES) {
                out.append("status:").append(prefix).append('=').append(marker).append('\n');
            }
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
    }
}
