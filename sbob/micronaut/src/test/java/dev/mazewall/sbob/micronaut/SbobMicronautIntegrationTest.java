package dev.mazewall.sbob.micronaut;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.mazewall.sbob.annotations.SbobScope;
import dev.mazewall.sbob.micronaut.internal.DryRunMicronautKernelBackend;
import dev.mazewall.sbob.runtime.StageK1Receipt;
import dev.mazewall.sbob.schema.ExitCode;
import dev.mazewall.sbob.schema.JvmEffect;
import dev.mazewall.sbob.schema.SbobFailureException;
import dev.mazewall.sbob.schema.SbobJvmProfile;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

// @ref: docs/architecture/proposal-sbob-static-generator.md
class SbobMicronautIntegrationTest {
    private static final String DEFAULT_SCOPE_ID =
            "dev/mazewall/sbob/micronaut/SbobMicronautIntegrationTest$OrderService#summarize(Ljava/lang/String;)Ljava/lang/String;";
    private static final String ZERO_SHA256 = "0".repeat(64);

    @Test
    void bootsRealMicronautContextEngagesStageK1AndEnforcesScopedBeansEndToEnd() {
        SbobMicronautRuntimeContext explicitContext =
                new SbobMicronautRuntimeContext(
                        profileWithScopes(false),
                        null,
                        Set.of(),
                        (Path) null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        IntegrationContextHolder.current = explicitContext;
        try (ApplicationContext context =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(Map.of("sbob.it.mode", "explicit"))
                        .start()) {
            SbobMicronautRuntimeContext resolved = context.getBean(SbobMicronautRuntimeContext.class);
            assertSame(explicitContext, resolved);
            assertTrue(resolved.isActive());

            SbobMicronautStageK1Listener listener = context.getBean(SbobMicronautStageK1Listener.class);
            StageK1Receipt receipt = resolved.stageK1Receipt();
            if (receipt == null) {
                receipt = listener.engageSteadyState(context);
            }
            assertNotNull(receipt);
            assertSame(receipt, resolved.stageK1Receipt());
            assertSame(receipt, listener.engageSteadyState(context));

            OrderService service = context.getBean(OrderService.class);
            assertEquals("ORDER:ALPHA", service.placeOrder("alpha"));
            assertEquals("SUMMARY:BETA", service.summarize("beta"));
            assertEquals(2, service.invocations.get());

            SbobFailureException undeclared =
                    assertThrows(SbobFailureException.class, () -> service.unregistered("gamma"));
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, undeclared.getExitCode());
            assertEquals(2, service.invocations.get());
        } finally {
            IntegrationContextHolder.current = null;
        }
    }

    @Test
    void blocksScopedBeanExecutionBeforeStageK1AndRejectsDisallowedLoggingOverrides() {
        SbobMicronautRuntimeContext ctx =
                new SbobMicronautRuntimeContext(
                        profileWithScopes(true),
                        null,
                        Set.of(),
                        (Path) null,
                        false,
                        new DryRunMicronautKernelBackend(),
                        null);
        SbobMicronautStageK1Listener listener = new SbobMicronautStageK1Listener(ctx);
        try (ApplicationContext appCtx =
                ApplicationContext.builder()
                        .deduceEnvironment(false)
                        .properties(Map.of("logging.file.name", "/tmp/forbidden.log"))
                        .start()) {
            assertNull(ctx.stageK1Receipt());
            SbobMicronautEnclaveDispatcher dispatcher = new SbobMicronautEnclaveDispatcher(ctx);
            SbobFailureException preK1 =
                    assertThrows(
                            SbobFailureException.class,
                            () -> dispatcher.execute("order-enclave", () -> "must-not-run"));
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, preK1.getExitCode());

            SbobFailureException overrideEx =
                    assertThrows(SbobFailureException.class, () -> listener.engageSteadyState(appCtx));
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, overrideEx.getExitCode());
        }
    }

    private static SbobJvmProfile profileWithScopes(boolean denyWrite) {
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
                  jarName: micronaut-it.jar
                  unsealedArchiveSha256: %s
                  canonicalContentSha256: %s
                  entryClass: dev/mazewall/sbob/micronaut/SbobMicronautIntegrationTest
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
                  - id: order-enclave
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
                                DEFAULT_SCOPE_ID,
                                denied);
        return SbobJvmProfile.Companion.fromYaml(yaml);
    }

    static final class IntegrationContextHolder {
        static volatile SbobMicronautRuntimeContext current;
    }

    @Factory
    @Requires(property = "sbob.it.mode", value = "explicit")
    static class IntegrationContextFactory {
        @Singleton
        @Replaces(SbobMicronautRuntimeContext.class)
        SbobMicronautRuntimeContext runtimeContext() {
            return IntegrationContextHolder.current;
        }
    }

    @Singleton
    static class OrderService {
        final AtomicInteger invocations = new AtomicInteger();

        @SbobScope(id = "order-enclave")
        public String placeOrder(String code) {
            invocations.incrementAndGet();
            return "ORDER:" + code.toUpperCase(Locale.ROOT);
        }

        @SbobScope
        public String summarize(String label) {
            invocations.incrementAndGet();
            return "SUMMARY:" + label.toUpperCase(Locale.ROOT);
        }

        @SbobScope(id = "undeclared-enclave")
        public String unregistered(String value) {
            invocations.incrementAndGet();
            return "UNREGISTERED:" + value;
        }
    }
}
