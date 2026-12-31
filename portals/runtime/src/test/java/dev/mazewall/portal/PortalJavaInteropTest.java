package dev.mazewall.portal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class PortalJavaInteropTest {
    @Test
    void tenantContextSupportsStaticJavaSupplierAndRunnableOverloads() {
        assertNull(PortalTenantContext.currentTenant());

        String result =
                PortalTenantContext.withTenant(
                        "tenant-alpha",
                        () -> {
                            assertEquals("tenant-alpha", PortalTenantContext.currentTenant());
                            return "ok-" + PortalTenantContext.currentTenant();
                        });
        assertEquals("ok-tenant-alpha", result);
        assertNull(PortalTenantContext.currentTenant());

        AtomicReference<String> observed = new AtomicReference<>();
        PortalTenantContext.withTenant(
                "tenant-beta",
                () -> {
                    observed.set(PortalTenantContext.currentTenant());
                });
        assertEquals("tenant-beta", observed.get());
        assertNull(PortalTenantContext.currentTenant());

        assertThrows(
                IllegalArgumentException.class,
                () -> PortalTenantContext.withTenant("   ", () -> "never"));
        assertThrows(
                IllegalArgumentException.class,
                () -> PortalTenantContext.withTenant("", () -> {}));
    }

    @Test
    void buildersDefaultsAndCanonicalPropertiesWorkCleanlyFromJava() {
        PortalRuntimeOptions defaults = PortalRuntimeOptions.defaults();
        assertEquals(PortalRuntimeOptions.DEFAULT_REPLY_GROUP_BYTES, defaults.getReplyGroupBytes());
        assertEquals(PortalRuntimeOptions.DEFAULT_REPLY_RUNTIME_BYTES, defaults.getReplyRuntimeBytes());

        PortalRestartBudget budget =
                PortalRestartBudget.builder(4, Duration.ofSeconds(30))
                        .initialBackoff(Duration.ofMillis(150))
                        .build();
        assertEquals(Duration.ofMillis(150), budget.getMaxBackoff());

        PortalRuntimeLimits limits =
                PortalRuntimeLimits.builder()
                        .workers(3)
                        .minWorkers(1)
                        .recyclePolicy(PortalRecyclePolicy.OneShot.INSTANCE)
                        .standbyWorkers(1)
                        .build();
        assertEquals(3, limits.getWorkers());
        assertEquals(1, limits.getMinWorkers());
        assertEquals(1, limits.getStandbyWorkers());

        PortalWorkerProfile profile = PortalWorkerProfile.builder().maxTasks(16).build();
        assertEquals(16, profile.getMaxTasks());
        assertEquals(1, profile.getMaxConcurrencyPerWorker());
        assertEquals(PortalWorkerProfile.defaults(), PortalWorkerProfile.builder().build());

        PortalIsolateConfig isolateConfig =
                PortalIsolateConfig.builder()
                        .limits(limits)
                        .options(defaults)
                        .workerProfile(profile)
                        .additionalJdkModules(Set.of("java.sql"))
                        .addJdkModule("java.xml")
                        .launchProfile(PortalLaunchProfile.strict().withJvmArgs(List.of("-Ddemo.flag=1")))
                        .build();
        assertEquals(limits, isolateConfig.getLimits());
        assertEquals(Set.of("java.sql", "java.xml"), isolateConfig.getAdditionalJdkModules());
        assertEquals(List.of("-Ddemo.flag=1"), isolateConfig.getLaunchProfile().getJvmArgs());
        PortalLaunchProfile strictWithArgs =
                PortalLaunchProfile.strict(Map.of(PortalLaunchMarker.APPROVED, "v1"), 2, List.of("-Ddemo.two=2"));
        assertEquals(List.of("-XX:ActiveProcessorCount=2", "-Ddemo.two=2"), strictWithArgs.getJvmArgs());
        assertThrows(
                IllegalArgumentException.class,
                () -> Portals.isolate(Runnable.class, PortalIsolateConfig.defaults()));
        PortalIsolateConfig defaultIsolate = PortalIsolateConfig.defaults();
        PortalIsolateConfig builtDefaultIsolate = PortalIsolateConfig.builder().build();
        assertEquals(defaultIsolate.getLimits(), builtDefaultIsolate.getLimits());
        assertEquals(defaultIsolate.getOptions(), builtDefaultIsolate.getOptions());
        assertEquals(defaultIsolate.getWorkerProfile(), builtDefaultIsolate.getWorkerProfile());
        assertEquals(defaultIsolate.getInstanceMode(), builtDefaultIsolate.getInstanceMode());
        assertEquals(defaultIsolate.getContainmentPolicy(), builtDefaultIsolate.getContainmentPolicy());
        assertEquals(defaultIsolate.getScratch(), builtDefaultIsolate.getScratch());

        String upperSha = "A".repeat(64);
        String lowerSha = "a".repeat(64);
        List<PortalNativeLibraryArtifact> libs = new ArrayList<>();
        libs.add(new PortalNativeLibraryArtifact("libdemo.so", Path.of("/opt/libdemo.so"), upperSha));
        Set<String> deps = new HashSet<>();
        deps.add("libc.so.6");
        PortalNativeLibrarySpec nativeSpec =
                PortalNativeLibrarySpec.builder("com.example.adapter", Path.of("/opt/adapter.jar"), upperSha)
                        .addAdapterModule("com.example.adapter.extra", Path.of("/opt/adapter-extra.jar"), upperSha)
                        .libraries(libs)
                        .allowedDependencies(deps)
                        .build();
        libs.clear();
        deps.clear();
        assertEquals(1, nativeSpec.getLibraries().size());
        assertEquals(2, nativeSpec.getAdapterModules().size());
        assertEquals(Set.of("libc.so.6"), nativeSpec.getAllowedDependencies());
        assertEquals(lowerSha, nativeSpec.getAdapterModuleSha256());

        PortalNativeImageSpec nativeImageSpec =
                PortalNativeImageSpec.builder(Path.of("/opt/native-worker"), upperSha)
                        .allowedDependencies(Set.of("libssl.so.3"))
                        .addAllowedDependency("libcrypto.so.3")
                        .build();
        assertEquals(Set.of("libssl.so.3", "libcrypto.so.3"), nativeImageSpec.getAllowedDependencies());

        Instant now = Instant.now();
        PortalDeathEvent event =
                new PortalDeathEvent(
                        "grp", 42L, 7, SlotRetirementReason.WORKER_FAILURE, 137, 9, false, null, now);
        assertEquals(7, event.getWorkerEpoch());
        PortalDeathEvent copied =
                event.copy(
                        event.getIsolationGroup(),
                        event.getWorkerPid(),
                        8,
                        event.getReason(),
                        event.getExitCode(),
                        event.getSignal(),
                        event.getOomKilled(),
                        event.getCrashReport(),
                        event.getTimestamp());
        assertEquals(8, copied.getWorkerEpoch());
    }
}
