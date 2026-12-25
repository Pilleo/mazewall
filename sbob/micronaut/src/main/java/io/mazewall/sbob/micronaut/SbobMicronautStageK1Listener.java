package io.mazewall.sbob.micronaut;

import io.mazewall.sbob.agent.SbobAgent;
import io.mazewall.sbob.runtime.SbobKernelLockdown;
import io.mazewall.sbob.runtime.StageK1Receipt;
import io.mazewall.sbob.runtime.StageK1Request;
import io.mazewall.sbob.schema.ExitCode;
import io.mazewall.sbob.schema.SbobFailureException;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.env.Environment;
import io.micronaut.context.event.ApplicationEventListener;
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
 */
@Singleton
public class SbobMicronautStageK1Listener implements ApplicationEventListener<ServerStartupEvent>, Ordered {
    private static final String REQUIRE_AGENT_PROPERTY = "sbob.micronaut.requireAgent";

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
        try {
            Environment env = context.getEnvironment();
            List<String> activeProfiles = new ArrayList<>(env.getActiveNames());
            Map<String, String> envProps = extractLoggingOverrideProperties(env);
            ClassLoader classLoader =
                    context.getClassLoader() != null
                            ? context.getClassLoader()
                            : Thread.currentThread().getContextClassLoader();
            if (runtimeContext.isBackedByAgent()) {
                return SbobAgent.engageSteadyState(activeProfiles, envProps, classLoader);
            }
            return runtimeContext.getOrEngageStageK1(
                    () ->
                            SbobKernelLockdown.INSTANCE.engageStageK1(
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
            return handleRatchetFailure(ex);
        } catch (Throwable ex) {
            return handleRatchetFailure(
                    new SbobFailureException(
                            ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                            "Unexpected Stage K1 ratchet failure: "
                                    + (ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName()),
                            List.of(),
                            ex));
        }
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
        for (String key : List.of("logger.config", "logging.config")) {
            env.getProperty(key, String.class).ifPresent(value -> collected.put(key, value));
        }
        return collected;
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
