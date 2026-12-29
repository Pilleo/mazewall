package io.mazewall.sbob.micronaut;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.mazewall.sbob.annotations.SbobScope;
import io.mazewall.sbob.micronaut.internal.DryRunMicronautKernelBackend;
import io.mazewall.sbob.runtime.StageK1Receipt;
import io.mazewall.sbob.schema.ExitCode;
import io.mazewall.sbob.schema.JvmEffect;
import io.mazewall.sbob.schema.SbobFailureException;
import io.mazewall.sbob.schema.SbobJvmProfile;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.order.Ordered;
import jakarta.inject.Singleton;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

// @ref: docs/architecture/proposal-sbob-static-generator.md
class SbobMicronautBridgeTest {
    private static final String DEFAULT_SIG_ID =
            "io/mazewall/sbob/micronaut/SbobMicronautBridgeTest$ScopedTarget#computeDefault(Ljava/lang/String;)Ljava/lang/String;";
    private static final String ZERO_SHA256 = "0".repeat(64);

    @Test
    void interceptsCustomAndDefaultSbobScopeAfterIdempotentStageK1AndFailsClosedOtherwise() {
        SbobJvmProfile profile = sampleProfile();
        SbobMicronautRuntimeContext explicitContext =
                new SbobMicronautRuntimeContext(
                        profile,
                        null,
                        Set.of(),
                        (Path) null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        ExplicitContextHolder.current = explicitContext;

        try (ApplicationContext context =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(java.util.Map.of("sbob.test.mode", "explicit"))
                        .start()) {
            SbobMicronautRuntimeContext resolvedCtx = context.getBean(SbobMicronautRuntimeContext.class);
            assertSame(explicitContext, resolvedCtx);
            assertTrue(resolvedCtx.isActive());
            assertNull(resolvedCtx.stageK1Receipt());

            SbobMicronautStageK1Listener listener = context.getBean(SbobMicronautStageK1Listener.class);
            assertEquals(Ordered.HIGHEST_PRECEDENCE, listener.getOrder());

            ScopedTarget target = context.getBean(ScopedTarget.class);
            SbobMicronautEnclaveDispatcher dispatcher = context.getBean(SbobMicronautEnclaveDispatcher.class);
            assertEquals(Set.of("custom-enclave", DEFAULT_SIG_ID), dispatcher.declaredEntrypointIds());
            assertNotNull(dispatcher.policyFor("custom-enclave"));

            SbobFailureException preK1 =
                    assertThrows(SbobFailureException.class, () -> target.computeCustom("hello"));
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, preK1.getExitCode());
            assertEquals(0, target.invocations.get());

            StageK1Receipt firstReceipt = listener.engageSteadyState(context);
            StageK1Receipt secondReceipt = listener.engageSteadyState(context);
            assertNotNull(firstReceipt);
            assertSame(firstReceipt, secondReceipt);
            assertSame(firstReceipt, resolvedCtx.stageK1Receipt());

            assertEquals("CUSTOM:HELLO", target.computeCustom("hello"));
            assertEquals("DEFAULT:WORLD", target.computeDefault("world"));
            assertEquals(2, target.invocations.get());

            SbobFailureException undeclared =
                    assertThrows(SbobFailureException.class, () -> target.computeUndeclared("nope"));
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, undeclared.getExitCode());
            assertEquals(2, target.invocations.get());
        } finally {
            ExplicitContextHolder.current = null;
        }
    }

    @Test
    void dormantContextIsNoOpByDefaultAndFailsClosedWhenRequireAgentIsTrue() {
        String previous = System.getProperty("sbob.micronaut.requireAgent");
        try {
            System.clearProperty("sbob.micronaut.requireAgent");
            try (ApplicationContext context =
                    ApplicationContext.builder()
                            .deduceEnvironment(false)
                            .start()) {
                SbobMicronautRuntimeContext runtimeContext = context.getBean(SbobMicronautRuntimeContext.class);
                assertTrue(!runtimeContext.isActive());
                assertNull(runtimeContext.stageK1Receipt());

                SbobMicronautStageK1Listener listener = context.getBean(SbobMicronautStageK1Listener.class);
                assertNull(listener.engageSteadyState(context));

                SbobMicronautEnclaveDispatcher dispatcher = context.getBean(SbobMicronautEnclaveDispatcher.class);
                assertTrue(dispatcher.declaredEntrypointIds().isEmpty());
                SbobFailureException dispatchEx =
                        assertThrows(
                                SbobFailureException.class,
                                () -> dispatcher.execute("custom-enclave", () -> "blocked"));
                assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, dispatchEx.getExitCode());

                System.setProperty("sbob.micronaut.requireAgent", "true");
                SbobMicronautRuntimeContext nonHaltingDormant =
                        new SbobMicronautRuntimeContext(
                                null,
                                null,
                                Set.of(),
                                null,
                                false,
                                new DryRunMicronautKernelBackend(),
                                null);
                SbobMicronautStageK1Listener strictListener = new SbobMicronautStageK1Listener(nonHaltingDormant);
                SbobFailureException requiredEx =
                        assertThrows(SbobFailureException.class, () -> strictListener.engageSteadyState(context));
                assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, requiredEx.getExitCode());
            }
        } finally {
            if (previous == null) {
                System.clearProperty("sbob.micronaut.requireAgent");
            } else {
                System.setProperty("sbob.micronaut.requireAgent", previous);
            }
        }
    }

    @Test
    void enforcesLoggingOverridesPropagatesErrorsValidatesBackendAndNormalizesBlankScopeId() {
        SbobJvmProfile profile = sampleProfile();
        SbobJvmProfile writeDeniedProfile = sampleProfile(true);
        assertThrows(
                NullPointerException.class,
                () -> new SbobMicronautRuntimeContext(profile, null, Set.of(), null, false, null, null));

        for (String key :
                List.of(
                        "logger.config",
                        "logging.config",
                        "LOGGING_CONFIG",
                        "logback.configurationFile",
                        "log4j2.configurationFile",
                        "log4j.configurationFile",
                        "java.util.logging.config.file")) {
            SbobMicronautRuntimeContext ctx =
                    new SbobMicronautRuntimeContext(
                            writeDeniedProfile,
                            null,
                            Set.of(),
                            null,
                            false,
                            new DryRunMicronautKernelBackend(),
                            null);
            SbobMicronautStageK1Listener listener = new SbobMicronautStageK1Listener(ctx);
            try (ApplicationContext appCtx =
                    ApplicationContext.builder()
                            .deduceEnvironment(false)
                            .properties(java.util.Map.of(key, "file:///tmp/evil-logback.xml"))
                            .start()) {
                SbobFailureException ex =
                        assertThrows(SbobFailureException.class, () -> listener.engageSteadyState(appCtx));
                assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.getExitCode());
            }
        }

        // Unresolved placeholder on logger.config must fail closed instead of being silently ignored.
        SbobMicronautRuntimeContext placeholderCtx =
                new SbobMicronautRuntimeContext(
                        writeDeniedProfile,
                        null,
                        Set.of(),
                        null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        SbobMicronautStageK1Listener placeholderListener = new SbobMicronautStageK1Listener(placeholderCtx);
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(java.util.Map.of("logger.config", "${MISSING_SBOB_LOG_CFG}"))
                        .start()) {
            SbobFailureException ex =
                    assertThrows(SbobFailureException.class, () -> placeholderListener.engageSteadyState(appCtx));
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.getExitCode());
        }

        // Fatal Error must propagate directly when haltOnFailure=false.
        io.mazewall.sbob.runtime.KernelEnforcementBackend failingBackend =
                new io.mazewall.sbob.runtime.KernelEnforcementBackend() {
                    @Override
                    public io.mazewall.enforcer.api.KernelFeatureMatrix probeCapabilities() {
                        throw new AssertionError("fatal-probe-error");
                    }

                    @Override
                    public void installProcessSeccomp(
                            io.mazewall.enforcer.api.Policy<
                                            ? extends io.mazewall.enforcer.api.PolicyScope.ProcessWideSafe,
                                            ? extends io.mazewall.enforcer.api.PolicyState.Uncompiled>
                                    policy) {}

                    @Override
                    public void applyProcessLandlockWriteAllowlist(
                            Set<? extends Path> writablePaths, boolean tsync) {}

                    @Override
                    public void applyPerTaskIoUringRestriction(boolean allowConnect) {}

                    @Override
                    public boolean hasActiveIoUringSqPollThread() {
                        return false;
                    }
                };
        SbobMicronautRuntimeContext errCtx =
                new SbobMicronautRuntimeContext(profile, null, Set.of(Path.of("/tmp")), null, false, failingBackend, null);
        assertThrows(
                UnsupportedOperationException.class,
                () -> errCtx.writableOverridePaths().add(Path.of("/")));
        SbobMicronautStageK1Listener errListener = new SbobMicronautStageK1Listener(errCtx);
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .start()) {
            AssertionError propagated =
                    assertThrows(AssertionError.class, () -> errListener.engageSteadyState(appCtx));
            assertEquals("fatal-probe-error", propagated.getMessage());
        }

        // Blank @SbobScope id falls back consistently to the JVM method signature descriptor.
        SbobMicronautRuntimeContext blankCtx =
                new SbobMicronautRuntimeContext(
                        profile,
                        null,
                        Set.of(),
                        null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        ExplicitContextHolder.current = blankCtx;
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(java.util.Map.of("sbob.test.mode", "explicit"))
                        .start()) {
            appCtx.getBean(SbobMicronautStageK1Listener.class).engageSteadyState(appCtx);
            WhitespaceScopeTarget blankTarget = appCtx.getBean(WhitespaceScopeTarget.class);
            SbobFailureException undeclared =
                    assertThrows(SbobFailureException.class, () -> blankTarget.computeBlank("x"));
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, undeclared.getExitCode());
            assertTrue(
                    undeclared.getMessage().contains(
                            "WhitespaceScopeTarget#computeBlank(Ljava/lang/String;)Ljava/lang/String;"));
        } finally {
            ExplicitContextHolder.current = null;
        }
    }

    @Singleton
    static class WhitespaceScopeTarget {
        @SbobScope(id = "   ")
        public String computeBlank(String input) {
            return input;
        }
    }

    private static SbobJvmProfile sampleProfile() {
        return sampleProfile(false);
    }

    private static SbobJvmProfile sampleProfile(boolean denyWrite) {
        String denied = JvmEffect.JVM_EFFECT_FS_READ.name();
        String absentEffects =
                denyWrite
                        ? "    - JVM_EFFECT_PROCESS_EXEC\n    - JVM_EFFECT_FS_WRITE_MUTATE"
                        : "    - JVM_EFFECT_PROCESS_EXEC";
        String yaml =
                """
                schemaVersion: "%s"
                runtimeKind: HOTSPOT_AOT
                subject:
                  jarName: test-micronaut.jar
                  unsealedArchiveSha256: %s
                  canonicalContentSha256: %s
                  entryClass: io/mazewall/sbob/micronaut/SbobMicronautBridgeTest
                  analysisJdk:
                    version: "25"
                    os: linux
                    arch: amd64
                runtimeInvariants:
                  allowedPackagingLayouts:
                    - CLASSPATH_DIR
                  landlockTsyncPolicy: ALLOW_SECCOMP_FALLBACK_PRE_V8
                  profilePolicy: CONFIG_ONLY
                classUniverse:
                  loaderDigestSha256: %s
                  allowlistSha256: %s
                  proxyAllowlistSha256: %s
                jdkModules:
                  appJdkModules:
                    - java.base
                  jlinkModules:
                    - java.base
                processEffects:
                  required:
                    - %s
                  absentAndDenied:
                %s
                  steadyStatePostStartupDrop: []
                scopedEntrypoints:
                  - id: custom-enclave
                    triggerType: SBOB_SCOPE
                    executionModel: DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS
                    handlerEffects: []
                    envelopeEffects: []
                    deniedEffects:
                      - %s
                  - id: "%s"
                    triggerType: SBOB_SCOPE
                    executionModel: DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS
                    handlerEffects: []
                    envelopeEffects: []
                    deniedEffects:
                      - %s
                """
                        .formatted(
                                SbobJvmProfile.SCHEMA_VERSION,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                ZERO_SHA256,
                                denied,
                                absentEffects,
                                denied,
                                DEFAULT_SIG_ID,
                                denied);
        return SbobJvmProfile.Companion.fromYaml(yaml);
    }

    static final class ExplicitContextHolder {
        static volatile SbobMicronautRuntimeContext current;
    }

    @Factory
    @Requires(property = "sbob.test.mode", value = "explicit")
    static class ExplicitContextFactory {
        @Singleton
        @Replaces(SbobMicronautRuntimeContext.class)
        SbobMicronautRuntimeContext runtimeContext() {
            return ExplicitContextHolder.current;
        }
    }

    @Singleton
    static class ScopedTarget {
        final AtomicInteger invocations = new AtomicInteger();

        @SbobScope(id = "custom-enclave")
        public String computeCustom(String input) {
            invocations.incrementAndGet();
            return "CUSTOM:" + input.toUpperCase(Locale.ROOT);
        }

        @SbobScope
        public String computeDefault(String input) {
            invocations.incrementAndGet();
            return "DEFAULT:" + input.toUpperCase(Locale.ROOT);
        }

        @SbobScope(id = "undeclared-enclave")
        public String computeUndeclared(String input) {
            invocations.incrementAndGet();
            return "UNDECLARED:" + input;
        }
    }
}
