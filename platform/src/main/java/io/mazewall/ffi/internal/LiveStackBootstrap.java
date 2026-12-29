package io.mazewall.ffi.internal;

import java.lang.reflect.Executable;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** Candidate preparation evidence only; startup registration never grants live authority. */
final class LiveStackBootstrap {
    private LiveStackBootstrap() {}

    enum Profile { CLOSED_V1 }

    enum Variant { ONLY }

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
            // JNI binding IDs (1 = UnixNativeDispatcher.open0, 2 = openat0), decoupled from kernel syscall routes.
            if (binding != 1 && binding != 2) {
                throw new IllegalArgumentException("binding outside supported JNI bindings");
            }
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
                // Kernel syscall ROUTE numbers (x86_64: SYS_open=2, SYS_openat=257; aarch64 SYS_openat=56 remains gated).
                if (route != 2 && route != 257) {
                    throw new IllegalArgumentException("route outside supported x86_64 routes");
                }
            }
            if (retransformFixture.isPresent()) {
                throw new IllegalArgumentException("retransform fixture retired; must be empty");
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

    record PinnedCorridorPlan(String canonicalPath, String sha256) {
        PinnedCorridorPlan {
            Objects.requireNonNull(canonicalPath);
            Objects.requireNonNull(sha256);
        }
    }

    static Optional<PinnedCorridorPlan> pinnedPlan() {
        String[] pair = pinnedPlan0();
        if (pair == null) {
            return Optional.empty();
        }
        if (pair.length != 2 || pair[0] == null || pair[1] == null) {
            throw new IllegalStateException("live deployment: invalid pinned corridor_plan response");
        }
        return Optional.of(new PinnedCorridorPlan(pair[0], pair[1]));
    }

    static void checkSeal(long installationId, long generation) {
        checkSeal0(installationId, generation);
    }

    // Routing only: the captured native snapshot, never this value, authorizes managed preparation.
    private static boolean managedIdentity(LiveDeploymentIdentity identity) {
        if (identity == null || identity.artifacts().size() > 640) return true;
        return identity.artifacts().stream().anyMatch(a ->
                a.role().equals("enforcer") || a.role().equals("kotlin_stdlib") || a.role().equals("jetbrains_annotations"));
    }

    // Observation only; native selects this callback only after capturing a protected v2 startup binding.
    private static String[] managedDeploymentInputsV2(LiveDeploymentIdentity identity, int startupVariant, String[] witnessNames) {
        if (identity == null || identity.profile() != Profile.CLOSED_V1 || identity.variant().ordinal() != startupVariant
                || identity.retransformFixture().isPresent() || !managedIdentity(identity)) {
            throw new UnsupportedOperationException("live deployment: profile/variant or incomplete fixture");
        }
        return ProductionDeploymentVerifier.observeV2(identity, witnessNames);
    }

    private static native boolean probe0();

    private static native long[] checkDeployment0(LiveDeploymentIdentity identity);

    private static native long[] enroll0(long installationId, Class<?>[] owners, Executable[] methods);

    private static native void prepareWorker0();

    private static native void checkSeal0(long installationId, long generation);

    private static native String[] pinnedPlan0();
}
