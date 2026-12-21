package io.mazewall.ffi.internal;

import java.io.IOException;
import java.lang.reflect.Executable;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/** Candidate preparation evidence only; startup registration never grants live authority. */
final class LiveStackBootstrap {
    private LiveStackBootstrap() {}

    enum Profile { CLOSED_V1, RETRANSFORM_TEST_V1 }

    enum Variant { ONLY, SHARED }

    record ArtifactIdentity(
            String role,
            String canonicalPath,
            String sha256,
            String buildId,
            String sourceBuildEvidenceId) {
        ArtifactIdentity {
            Objects.requireNonNull(role);
            Objects.requireNonNull(canonicalPath);
            Objects.requireNonNull(sha256);
            Objects.requireNonNull(buildId);
            Objects.requireNonNull(sourceBuildEvidenceId);
        }
    }

    record BindingTarget(int binding, String artifactRole, long entryOffset) {
        BindingTarget {
            if (binding != 1 && binding != 2) throw new IllegalArgumentException("binding outside v1");
            Objects.requireNonNull(artifactRole);
        }
    }

    record DependencyTarget(
            String ownerRole, long resolvedSlotOffset, String targetRole, long targetOffset) {
        DependencyTarget {
            Objects.requireNonNull(ownerRole);
            Objects.requireNonNull(targetRole);
        }
    }

    record RetransformFixture(
            String jarArtifactId,
            String libinstrumentArtifactId,
            String controllerClass,
            String targetClass) {
        RetransformFixture {
            Objects.requireNonNull(jarArtifactId);
            Objects.requireNonNull(libinstrumentArtifactId);
            Objects.requireNonNull(controllerClass);
            Objects.requireNonNull(targetClass);
        }
    }

    record LiveDeploymentIdentity(
            Profile profile,
            Variant variant,
            String sourceEvidenceId,
            List<ArtifactIdentity> artifacts,
            List<String> effectiveVmArguments,
            List<String> orderedClasspath,
            String helperArtifactId,
            List<BindingTarget> bindingTargets,
            List<DependencyTarget> dependencyTargets,
            List<Integer> routeSubset,
            Optional<RetransformFixture> retransformFixture) {
        LiveDeploymentIdentity {
            Objects.requireNonNull(profile);
            Objects.requireNonNull(variant);
            Objects.requireNonNull(sourceEvidenceId);
            artifacts = List.copyOf(artifacts);
            effectiveVmArguments = List.copyOf(effectiveVmArguments);
            orderedClasspath = List.copyOf(orderedClasspath);
            Objects.requireNonNull(helperArtifactId);
            bindingTargets = List.copyOf(bindingTargets);
            dependencyTargets = List.copyOf(dependencyTargets);
            routeSubset = List.copyOf(routeSubset);
            Objects.requireNonNull(retransformFixture);
            for (int route : routeSubset) {
                if (route != 2 && route != 257) throw new IllegalArgumentException("route outside v1");
            }
            if ((profile == Profile.RETRANSFORM_TEST_V1) != retransformFixture.isPresent()) {
                throw new IllegalArgumentException("fixture must match profile");
            }
        }
    }

    static long[] checkDeployment(LiveDeploymentIdentity identity) {
        return checkDeployment0(identity);
    }

    static long[] enroll(long installationId, Class<?>[] owners, Executable[] methods) {
        return enroll0(installationId, owners, methods);
    }

    static void prepareWorker() {
        prepareWorker0();
    }

    static void checkSeal(long installationId, long generation) {
        checkSeal0(installationId, generation);
    }

    static void checkManagedLayout(LiveDeploymentIdentity identity, Map<String, ArtifactIdentity> artifacts, List<String> classpath) {
        ProductionDeploymentVerifier.checkManagedLayout(
                identity, artifacts, classpath, ProductionDeploymentVerifier.EXTENDED_NATIVE_ROLES, true);
    }

    // The test harness freezes this manifest before starting the disposable child.
    private static void checkFixtureExpected(LiveDeploymentIdentity identity) throws IOException {
        var name = System.getProperty("mazewall.fixture.expected");
        if (name == null) throw new UnsupportedOperationException("live deployment: fixture expectations absent");
        var path = Path.of(name);
        if (!path.isAbsolute() || !path.toRealPath().equals(path) || !Files.isRegularFile(path)) {
            throw new UnsupportedOperationException("live deployment: fixture expectations path");
        }
        if (Files.size(path) > 65536) throw new UnsupportedOperationException("live deployment: fixture expectations oversized");
        var expected = new HashMap<String, String>();
        for (var line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            var parts = line.split("\t", -1);
            if (parts.length != 5 || expected.put(parts[0], line) != null) {
                throw new UnsupportedOperationException("live deployment: fixture expectations format");
            }
        }
        if (expected.size() != identity.artifacts().size()) throw new UnsupportedOperationException("live deployment: fixture expectations count");
        for (var artifact : identity.artifacts()) {
            var line = String.join("\t", artifact.role(), artifact.canonicalPath(), artifact.sha256(), artifact.buildId(), artifact.sourceBuildEvidenceId());
            if (!line.equals(expected.get(artifact.role()))) throw new UnsupportedOperationException("live deployment: fixture expectation mismatch");
        }
    }

    // Invoked only by the registered preparation native, before any enrollment gate.
    private static String[] deploymentInputs(LiveDeploymentIdentity identity, int startupVariant) {
        try {
            if (identity == null || identity.profile() != Profile.CLOSED_V1
                    || identity.variant().ordinal() != startupVariant || identity.retransformFixture().isPresent()) {
                throw new UnsupportedOperationException("live deployment: profile/variant or incomplete fixture");
            }
            var fixtureArtifacts = new HashMap<String, ArtifactIdentity>();
            for (var artifact : identity.artifacts()) {
                if (fixtureArtifacts.put(artifact.role(), artifact) != null) {
                    throw new UnsupportedOperationException("live deployment: duplicate fixture role");
                }
            }
            checkManagedLayout(identity, fixtureArtifacts, identity.orderedClasspath());
            checkFixtureExpected(identity);
            var roles = identity.artifacts().stream().map(ArtifactIdentity::role).toList();
            var artifacts = ProductionDeploymentVerifier.verifyDeploymentInputs(identity, false, null, false, true, roles);
            int routeMask = (identity.routeSubset().contains(2) ? 1 : 0) | (identity.routeSubset().contains(257) ? 2 : 0);
            return ProductionDeploymentVerifier.buildNativeProjectionV1(
                    artifacts, "mazewall-t4/2", identity.profile(), true, routeMask,
                    artifacts.containsKey("libzip"), artifacts.containsKey("libsimdsort"), true);
        } catch (IOException | URISyntaxException | NoSuchAlgorithmException | ClassNotFoundException failure) {
            throw new UnsupportedOperationException("live deployment: artifact inspection failed", failure);
        }
    }

    private static native boolean probe0();

    private static native long[] checkDeployment0(LiveDeploymentIdentity identity);

    private static native long[] enroll0(long installationId, Class<?>[] owners, Executable[] methods);

    private static native void prepareWorker0();

    private static native void checkSeal0(long installationId, long generation);
}
