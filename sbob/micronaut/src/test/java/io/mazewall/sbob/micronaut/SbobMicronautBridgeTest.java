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

    private static SbobJvmProfile sampleProfile() {
        String denied = JvmEffect.JVM_EFFECT_FS_READ.name();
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
                    - JVM_EFFECT_PROCESS_EXEC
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
