package dev.mazewall.sbob.spring

import dev.mazewall.sbob.agent.SbobAgent
import org.springframework.boot.autoconfigure.AutoConfiguration
import org.springframework.boot.autoconfigure.condition.AnyNestedCondition
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
import org.springframework.boot.autoconfigure.condition.SearchStrategy
import org.springframework.context.ApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Condition
import org.springframework.context.annotation.ConditionContext
import org.springframework.context.annotation.Conditional
import org.springframework.context.annotation.ConfigurationCondition.ConfigurationPhase
import org.springframework.core.type.AnnotatedTypeMetadata

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal class ActiveSbobAgentCondition : Condition {
    override fun matches(
        context: ConditionContext,
        metadata: AnnotatedTypeMetadata,
    ): Boolean {
        val appContext = context.resourceLoader as? ApplicationContext
        if (appContext != null && appContext.parent != null) {
            return false
        }
        if (context.beanFactory?.parentBeanFactory != null) {
            return false
        }
        return SbobAgent.activeState() != null
    }
}

internal class SbobContextAvailableCondition : AnyNestedCondition(ConfigurationPhase.REGISTER_BEAN) {
    @ConditionalOnBean(SbobRuntimeContext::class, search = SearchStrategy.CURRENT)
    class ExplicitRuntimeContext

    @Conditional(ActiveSbobAgentCondition::class)
    class ActiveAgentState
}

/**
 * Spring Boot auto-configuration wiring Stage K1 steady-state kernel ratchet and scoped enclave
 * dispatch when a [SbobRuntimeContext] bean or active SBoB `-javaagent` is present on the root
 * application context.
 */
@AutoConfiguration
public open class SbobStageK1AutoConfiguration {
    @Bean
    @Conditional(ActiveSbobAgentCondition::class)
    @ConditionalOnMissingBean(SbobRuntimeContext::class)
    public open fun sbobRuntimeContext(): SbobRuntimeContext =
        checkNotNull(SbobRuntimeContext.fromActiveAgentOrNull()) {
            "Expected active SbobAgent runtime state when ActiveSbobAgentCondition matched"
        }

    @Bean
    @Conditional(SbobContextAvailableCondition::class)
    @ConditionalOnMissingBean(SbobStageK1RatchetListener::class)
    public open fun sbobStageK1RatchetListener(runtimeContext: SbobRuntimeContext): SbobStageK1RatchetListener = SbobStageK1RatchetListener(runtimeContext)

    @Bean
    @Conditional(SbobContextAvailableCondition::class)
    @ConditionalOnMissingBean(SbobEnclaveDispatcher::class)
    public open fun sbobEnclaveDispatcher(runtimeContext: SbobRuntimeContext): SbobEnclaveDispatcher = SbobEnclaveDispatcher(runtimeContext)
}
