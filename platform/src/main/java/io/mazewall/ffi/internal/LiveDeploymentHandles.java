package io.mazewall.ffi.internal;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

final class LiveDeploymentHandles {
    private static final String ENFORCER_ANCHOR = "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap";
    private static final String PLACEHOLDER_SHA256 = "0".repeat(64);

    private LiveDeploymentHandles() {}

    static LiveDeploymentHandle of(LiveStackBootstrap.LiveDeploymentIdentity identity) {
        return new LiveDeploymentHandle(identity);
    }

    static Optional<LiveDeploymentHandle.PinnedCorridorPlan> pinnedCorridorPlan() {
        return LiveStackBootstrap.pinnedPlan()
                .map(p -> new LiveDeploymentHandle.PinnedCorridorPlan(Path.of(p.canonicalPath()), p.sha256()));
    }

    static LiveDeploymentHandle fromProtectedStartup() {
        return fromProtectedStartup(ManagementFactory.getRuntimeMXBean().getInputArguments(), resolveEnforcerJar());
    }

    static LiveDeploymentHandle fromProtectedStartup(List<String> vmArguments, Path enforcerJar) {
        try {
            Path agentPath = ProductionDeploymentVerifier.extractCheckedAgentPath(vmArguments);
            if (enforcerJar == null || !enforcerJar.isAbsolute()
                    || !enforcerJar.toRealPath().equals(enforcerJar)
                    || !Files.isRegularFile(enforcerJar)
                    || Files.isSameFile(agentPath, enforcerJar)) {
                throw new UnsupportedOperationException("live deployment: enforcer artifact invalid");
            }
            var artifacts = List.of(
                    new LiveStackBootstrap.ArtifactIdentity("agent", agentPath.toString(), PLACEHOLDER_SHA256, "00", "protected-startup"),
                    new LiveStackBootstrap.ArtifactIdentity("enforcer", enforcerJar.toString(), PLACEHOLDER_SHA256, "sha256:" + PLACEHOLDER_SHA256, "protected-startup"));
            var identity = new LiveStackBootstrap.LiveDeploymentIdentity(
                    LiveStackBootstrap.Profile.CLOSED_V1,
                    LiveStackBootstrap.Variant.ONLY,
                    "protected-startup",
                    artifacts,
                    List.of(),
                    List.of(),
                    "helper",
                    List.of(
                            new LiveStackBootstrap.BindingTarget(1, "libnio", 1L),
                            new LiveStackBootstrap.BindingTarget(2, "libnio", 2L)),
                    List.of(),
                    List.of(2, 257),
                    Optional.empty());
            return new LiveDeploymentHandle(identity);
        } catch (IOException failure) {
            throw new UnsupportedOperationException("live deployment: protected startup path resolution failed", failure);
        }
    }

    private static Path resolveEnforcerJar() {
        try {
            Class<?> anchor = Class.forName(ENFORCER_ANCHOR, false, ClassLoader.getSystemClassLoader());
            var source = anchor.getProtectionDomain().getCodeSource();
            if (source == null || source.getLocation() == null) {
                throw new IllegalStateException("live deployment: missing enforcer CodeSource");
            }
            return Path.of(source.getLocation().toURI()).toRealPath();
        } catch (ClassNotFoundException | URISyntaxException | IOException failure) {
            throw new IllegalStateException("live deployment: cannot resolve enforcer artifact", failure);
        }
    }
}
