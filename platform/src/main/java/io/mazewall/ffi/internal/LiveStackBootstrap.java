package io.mazewall.ffi.internal;

import java.io.IOException;
import java.lang.reflect.Executable;
import java.net.URISyntaxException;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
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

    static void checkManagedWitness(Class<?> type, String path) throws IOException, URISyntaxException {
        ProductionDeploymentVerifier.checkManagedWitness(type, path);
    }

    static void checkFixtureSignature(Class<?> type) throws NoSuchMethodException {
        ProductionDeploymentVerifier.checkFixtureSignature(type);
    }

    static void checkBridgeSignature(Class<?> type) throws NoSuchMethodException {
        ProductionDeploymentVerifier.checkBridgeSignature(type);
    }

    static String[] nativeProjection(Map<String, ArtifactIdentity> artifacts, List<Integer> routes) {
        var result = new ArrayList<String>();
        for (String role : ProductionDeploymentVerifier.BASE_NATIVE_ROLES) {
            result.add(artifacts.get(role).canonicalPath());
            result.add(artifacts.get(role).buildId());
        }
        result.add(Integer.toString((routes.contains(2) ? 1 : 0) | (routes.contains(257) ? 2 : 0)));
        return result.toArray(String[]::new);
    }

    static String[] nativeProjectionV1(
            Map<String, ArtifactIdentity> artifacts,
            Profile profile,
            int routeMask,
            boolean zipPresent,
            boolean simdPresent) {
        return ProductionDeploymentVerifier.buildNativeProjectionV1(
                artifacts, "mazewall-t4/1", profile, false, routeMask, zipPresent, simdPresent, false);
    }

    static void checkManagedPrefix(LiveDeploymentIdentity identity, Map<String, ArtifactIdentity> artifacts, List<String> classpath) {
        ProductionDeploymentVerifier.checkManagedPrefix(
                identity, artifacts, classpath, ProductionDeploymentVerifier.BASE_NATIVE_ROLES, false);
    }

    static void checkManagedLayout(LiveDeploymentIdentity identity, Map<String, ArtifactIdentity> artifacts, List<String> classpath) {
        ProductionDeploymentVerifier.checkManagedLayout(
                identity, artifacts, classpath, ProductionDeploymentVerifier.BASE_NATIVE_ROLES, false);
    }

    // Routing only: the captured native snapshot, never this value, authorizes managed preparation.
    private static boolean managedIdentity(LiveDeploymentIdentity identity) {
        if (identity == null || identity.artifacts().size() > 128) return true;
        return identity.artifacts().stream().anyMatch(a ->
                a.role().equals("enforcer") || (ProductionDeploymentVerifier.MANAGED_ROLES.contains(a.role()) && !a.role().equals("helper")));
    }

    // Observation only; native selects this callback only after capturing a protected startup binding.
    private static String[] managedDeploymentInputs(LiveDeploymentIdentity identity, int startupVariant) {
        if (identity == null || identity.profile() != Profile.CLOSED_V1 || identity.variant().ordinal() != startupVariant
                || identity.retransformFixture().isPresent() || !managedIdentity(identity)) {
            throw new UnsupportedOperationException("live deployment: profile/variant or incomplete fixture");
        }
        return ProductionDeploymentVerifier.observe(identity);
    }

    // Observation only; native selects this callback only after capturing a protected v2 startup binding.
    private static String[] managedDeploymentInputsV2(LiveDeploymentIdentity identity, int startupVariant, String[] witnessNames) {
        if (identity == null || identity.profile() != Profile.CLOSED_V1 || identity.variant().ordinal() != startupVariant
                || identity.retransformFixture().isPresent() || !managedIdentity(identity)) {
            throw new UnsupportedOperationException("live deployment: profile/variant or incomplete fixture");
        }
        return ProductionDeploymentVerifier.observeV2(identity, witnessNames);
    }

    // Invoked by the registered preparation native, before any enrollment gate.
    static String[] deploymentInputs(LiveDeploymentIdentity identity, int startupVariant) {
        try {
            boolean retransform = identity != null && identity.profile() == Profile.RETRANSFORM_TEST_V1;
            var fixture = retransform ? identity.retransformFixture().orElse(null) : null;
            if (identity == null
                    || (!retransform && (identity.profile() != Profile.CLOSED_V1 || identity.retransformFixture().isPresent()))
                    || identity.variant().ordinal() != startupVariant
                    || (retransform && (fixture == null
                        || !fixture.jarArtifactId().equals("retransform_jar")
                        || !fixture.libinstrumentArtifactId().equals("libinstrument")
                        || !fixture.controllerClass().equals("io.mazewall.ffi.internal.LiveRetransformAgent")
                        || fixture.targetClass().isBlank()))) {
                throw new UnsupportedOperationException("live deployment: profile/variant or incomplete fixture");
            }
            if (managedIdentity(identity)) {
                var managedArtifacts = new HashMap<String, ArtifactIdentity>();
                for (var artifact : identity.artifacts()) managedArtifacts.put(artifact.role(), artifact);
                checkManagedPrefix(identity, managedArtifacts, identity.orderedClasspath());
                throw new UnsupportedOperationException("live deployment: managed expectations unavailable");
            }
            var roles = retransform
                    ? List.of("agent", "helper", "java", "release", "modules", "libjvm", "libjava", "libnio", "libc", "loader", "libinstrument", "retransform_jar")
                    : ProductionDeploymentVerifier.BASE_NATIVE_ROLES;
            var artifacts = ProductionDeploymentVerifier.verifyDeploymentInputs(identity, retransform, fixture, true, false, roles);
            return nativeProjection(artifacts, identity.routeSubset());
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
