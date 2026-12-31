package dev.mazewall.sbob.micronaut;

import dev.mazewall.sbob.agent.SbobAgent;
import dev.mazewall.sbob.runtime.JvmRuntimeFlagValidator;
import dev.mazewall.sbob.runtime.SbobKernelLockdown;
import dev.mazewall.sbob.runtime.StageK1Receipt;
import dev.mazewall.sbob.runtime.StageK1Request;
import dev.mazewall.sbob.schema.ExitCode;
import dev.mazewall.sbob.schema.SbobFailureException;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.env.Environment;
import io.micronaut.context.env.PropertySource;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.core.order.Ordered;
import io.micronaut.runtime.server.event.ServerStartupEvent;
import jakarta.inject.Singleton;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Compile-time-DI Micronaut {@link ApplicationEventListener} running at {@link Ordered#HIGHEST_PRECEDENCE}
 * on {@link ServerStartupEvent} so server socket binding finishes under Stage K0 and Stage K1 locks down
 * strictly before application startup listeners complete.
 *
 * <p><strong>Accept-window note:</strong> {@link ServerStartupEvent} fires after the HTTP server socket
 * binds and may already accept connections; requests arriving before Stage K1 Seccomp/Landlock TSYNC
 * finishes execute under Stage K0 privileges. Non-server agent-instrumented Micronaut contexts trigger
 * Stage K1 on {@code StartupEvent} via {@code NonServerStartupStageK1Listener} when no
 * {@code EmbeddedServer} bean is registered.
 */
@Singleton
public class SbobMicronautStageK1Listener implements ApplicationEventListener<ServerStartupEvent>, Ordered {
    private static final String REQUIRE_AGENT_PROPERTY = "sbob.micronaut.requireAgent";
    private static final List<String> LOGGING_OVERRIDE_KEYS =
            List.of(
                    "logging.file.name",
                    "logging.file.path",
                    "LOGGING_FILE_NAME",
                    "LOGGING_FILE_PATH",
                    "logger.config",
                    "logging.config",
                    "LOGGING_CONFIG",
                    "logback.configurationFile",
                    "logback.configuration.file",
                    "log4j2.configurationFile",
                    "log4j2.configuration.file",
                    "log4j.configurationFile",
                    "log4j.configuration.file",
                    "java.util.logging.config.file");

    private final SbobMicronautRuntimeContext runtimeContext;

    /** Creates the listener wired to the singleton {@link SbobMicronautRuntimeContext}. */
    public SbobMicronautStageK1Listener(SbobMicronautRuntimeContext runtimeContext) {
        this.runtimeContext = runtimeContext;
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    @Override
    public void onApplicationEvent(ServerStartupEvent event) {
        engageSteadyState(event.getSource().getApplicationContext());
    }

    /** Executes idempotent Stage K1 steady-state lockdown against {@code context}. */
    @Nullable
    public StageK1Receipt engageSteadyState(ApplicationContext context) {
        if (!runtimeContext.isActive()) {
            if (Boolean.getBoolean(REQUIRE_AGENT_PROPERTY)) {
                SbobFailureException ex =
                        new SbobFailureException(
                                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                                "SbobAgent is not active and sbob.micronaut.requireAgent=true",
                                List.of(),
                                null);
                handleRatchetFailure(ex);
            }
            return null;
        }
        boolean delegatedToAgent = false;
        try {
            Environment env = context.getEnvironment();
            List<String> activeProfiles = new ArrayList<>(env.getActiveNames());
            Map<String, String> envProps = extractLoggingOverrideProperties(env);
            ClassLoader classLoader = resolveClassLoader(context);
            if (runtimeContext.isBackedByAgent()) {
                delegatedToAgent = true;
                return SbobAgent.engageSteadyState(activeProfiles, envProps, classLoader);
            }
            return runtimeContext.getOrEngageStageK1(
                    () ->
                            SbobKernelLockdown.engageStageK1(
                                    new StageK1Request(
                                            runtimeContext.profile(),
                                            activeProfiles,
                                            envProps,
                                            System.getenv(),
                                            runtimeContext.writableOverridePaths(),
                                            runtimeContext.procFdInfoDir(),
                                            internalName -> {
                                                loadPhase0Class(internalName, classLoader);
                                                return kotlin.Unit.INSTANCE;
                                            }),
                                    runtimeContext.backend()));
        } catch (SbobFailureException ex) {
            if (delegatedToAgent && !runtimeContext.haltOnFailure()) {
                // SbobAgent.engageSteadyState already logged the failure to System.err.
                throw ex;
            }
            return handleRatchetFailure(ex);
        } catch (Throwable ex) {
            if (ex instanceof Error err) {
                if (runtimeContext.haltOnFailure()) {
                    logFatalErrorBeforeHalt(err);
                    Runtime.getRuntime().halt(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE.getCode());
                }
                throw err;
            }
            return handleRatchetFailure(
                    new SbobFailureException(
                            ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                            "Unexpected Stage K1 ratchet failure: "
                                    + (ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName()),
                            List.of(),
                            ex));
        }
    }

    private static ClassLoader resolveClassLoader(ApplicationContext context) {
        if (context.getClassLoader() != null) {
            return context.getClassLoader();
        }
        ClassLoader tccl = Thread.currentThread().getContextClassLoader();
        return tccl != null ? tccl : ClassLoader.getSystemClassLoader();
    }

    private static Class<?> loadPhase0Class(String internalName, ClassLoader classLoader) {
        try {
            return Class.forName(internalName.replace('/', '.'), true, classLoader);
        } catch (ClassNotFoundException ex) {
            throw new SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Missing Phase-0 pre-init class '" + internalName + "'",
                    List.of(),
                    ex);
        }
    }

    private static Map<String, String> extractLoggingOverrideProperties(Environment env) {
        Map<String, String> collected = new LinkedHashMap<>();
        for (String key : LOGGING_OVERRIDE_KEYS) {
            collectPropertyIfPresent(env, key, collected);
        }
        for (PropertySource source : env.getPropertySources()) {
            for (String name : source) {
                if (!collected.containsKey(name) && JvmRuntimeFlagValidator.isLoggingOverrideKey(name)) {
                    collectPropertyIfPresent(env, name, collected);
                }
            }
        }
        return collected;
    }

    private static void collectPropertyIfPresent(
            Environment env, String key, Map<String, String> collected) {
        try {
            env.getProperty(key, String.class)
                    .filter(value -> !value.isBlank())
                    .ifPresent(value -> collected.put(key, value));
        } catch (RuntimeException ignored) {
            if (env.containsProperty(key)) {
                collected.put(key, "<unresolved-placeholder:" + key + ">");
            }
        }
    }

    private static void logFatalErrorBeforeHalt(Error err) {
        try {
            Throwable cause = err.getCause();
            String causeSuffix =
                    cause != null
                            ? " (caused by "
                                    + cause.getClass().getName()
                                    + ": "
                                    + (cause.getMessage() != null ? cause.getMessage() : "")
                                    + ")"
                            : "";
            String errMessage = err.getMessage() != null ? err.getMessage() : "";
            System.err.println(
                    "[" + ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE.name()
                            + " (" + ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE.getCode() + ")] "
                            + err.getClass().getName() + ": " + errMessage + causeSuffix);
        } catch (Throwable ignored) {
            // Best-effort diagnostic before immediate JVM halt.
        }
    }

    private StageK1Receipt handleRatchetFailure(SbobFailureException ex) {
        System.err.println(
                "[" + ex.getExitCode().name() + " (" + ex.getExitCode().getCode() + ")] "
                        + (ex.getMessage() != null ? ex.getMessage() : ""));
        if (runtimeContext.haltOnFailure()) {
            Runtime.getRuntime().halt(ex.getExitCode().getCode());
        }
        throw ex;
    }
}
