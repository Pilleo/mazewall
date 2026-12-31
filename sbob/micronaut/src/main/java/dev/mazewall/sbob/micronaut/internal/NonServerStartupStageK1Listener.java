package dev.mazewall.sbob.micronaut.internal;

import dev.mazewall.sbob.micronaut.SbobMicronautRuntimeContext;
import dev.mazewall.sbob.micronaut.SbobMicronautStageK1Listener;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.BeanContext;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.context.event.StartupEvent;
import io.micronaut.core.order.Ordered;
import io.micronaut.runtime.server.EmbeddedServer;
import jakarta.inject.Singleton;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Fallback {@link StartupEvent} listener engaging Stage K1 for agent-instrumented non-server
 * Micronaut contexts (CLI/worker/messaging apps with no {@link EmbeddedServer} bean).
 *
 * <p>Server applications continue to ratchet on {@code ServerStartupEvent} via
 * {@link SbobMicronautStageK1Listener}. Explicit non-agent test contexts are left under manual
 * control so Phase-0 pre-ratchet assertions remain deterministic. Raw {@code ApplicationContext.run()}
 * non-server apps carrying {@code micronaut-http-server-netty} on the classpath should set
 * {@code micronaut.server.netty.enabled=false} (for non-Netty server modules, exclude the server
 * dependency) or call {@link SbobMicronautStageK1Listener#engageSteadyState} explicitly.
 */
@Singleton
public final class NonServerStartupStageK1Listener
        implements ApplicationEventListener<StartupEvent>, Ordered {
    private static final String REQUIRE_AGENT_PROPERTY = "sbob.micronaut.requireAgent";
    private final SbobMicronautRuntimeContext runtimeContext;
    private final SbobMicronautStageK1Listener stageK1Listener;

    /** Creates the non-server fallback listener wired to the singleton SBoB beans. */
    public NonServerStartupStageK1Listener(
            SbobMicronautRuntimeContext runtimeContext,
            SbobMicronautStageK1Listener stageK1Listener) {
        this.runtimeContext = runtimeContext;
        this.stageK1Listener = stageK1Listener;
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    @Override
    public void onApplicationEvent(StartupEvent event) {
        BeanContext source = event.getSource();
        if (!(source instanceof ApplicationContext appContext)) {
            return;
        }
        if (!runtimeContext.isActive() && Boolean.getBoolean(REQUIRE_AGENT_PROPERTY)) {
            stageK1Listener.engageSteadyState(appContext);
            return;
        }
        if (!runtimeContext.isBackedByAgent() || appContext.containsBean(EmbeddedServer.class)) {
            return;
        }
        stageK1Listener.engageSteadyState(appContext);
    }
}
