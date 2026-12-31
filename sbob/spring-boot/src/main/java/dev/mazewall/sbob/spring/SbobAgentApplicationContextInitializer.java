package dev.mazewall.sbob.spring;

import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Root-context {@link ApplicationContextInitializer} registering {@link SbobRuntimeContext},
 * {@link SbobStageK1RatchetListener}, and {@link SbobEnclaveDispatcher} at runtime when an active
 * HotSpot SBoB {@code -javaagent} is present.
 *
 * <p>Implemented as a package-private Java class so {@code
 * org.springframework.core.io.support.SpringFactoriesLoader} does not invoke {@code
 * KotlinDetector.isKotlinType} and require optional {@code kotlin-reflect} on pure-Java Spring Boot
 * applications while keeping the module Kotlin ABI surface unchanged.
 */
final class SbobAgentApplicationContextInitializer
        implements ApplicationContextInitializer<ConfigurableApplicationContext> {
    private static final String CONTEXT_BEAN_NAME = "sbobRuntimeContext";
    private static final String RATCHET_BEAN_NAME = "sbobStageK1RatchetListener";
    private static final String DISPATCHER_BEAN_NAME = "sbobEnclaveDispatcher";

    /** No-arg constructor used by Spring {@code SpringFactoriesLoader}. */
    SbobAgentApplicationContextInitializer() {}

    @Override
    public void initialize(final ConfigurableApplicationContext applicationContext) {
        if (applicationContext.getParent() != null) {
            return;
        }
        SbobRuntimeContext runtimeContext = SbobRuntimeContext.Companion.fromActiveAgentOrNull(null);
        if (runtimeContext == null) {
            return;
        }
        ConfigurableListableBeanFactory beanFactory = applicationContext.getBeanFactory();
        if (hasBean(beanFactory, CONTEXT_BEAN_NAME, SbobRuntimeContext.class)) {
            return;
        }
        beanFactory.registerSingleton(CONTEXT_BEAN_NAME, runtimeContext);
        if (!hasBean(beanFactory, RATCHET_BEAN_NAME, SbobStageK1RatchetListener.class)) {
            beanFactory.registerSingleton(
                    RATCHET_BEAN_NAME,
                    new SbobStageK1RatchetListener(runtimeContext, System::getenv));
        }
        if (!hasBean(beanFactory, DISPATCHER_BEAN_NAME, SbobEnclaveDispatcher.class)) {
            beanFactory.registerSingleton(
                    DISPATCHER_BEAN_NAME,
                    new SbobEnclaveDispatcher(runtimeContext));
        }
    }

    private static boolean hasBean(
            final ConfigurableListableBeanFactory beanFactory,
            final String beanName,
            final Class<?> beanType) {
        return beanFactory.containsBeanDefinition(beanName)
                || beanFactory.containsSingleton(beanName)
                || beanFactory.getBeanNamesForType(beanType, false, false).length > 0;
    }
}
