package io.mazewall.sbob.spring

import io.mazewall.sbob.agent.SbobAgent
import org.springframework.boot.autoconfigure.AutoConfiguration
import org.springframework.boot.autoconfigure.condition.AnyNestedCondition
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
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
    ): Boolean = SbobAgent.activeState() != null
}

internal class SbobContextAvailableCondition : AnyNestedCondition(ConfigurationPhase.REGISTER_BEAN) {
    @ConditionalOnBean(SbobRuntimeContext::class)
    class ExplicitRuntimeContext

    @Conditional(ActiveSbobAgentCondition::class)
    class ActiveAgentState
}

/**
 * Spring Boot auto-configuration wiring pre-ratchet HTTP/management traffic gates, MQ startup
 * deferral, and Stage K1 steady-state kernel ratchet when a [SbobRuntimeContext] bean or active
 * SBoB `-javaagent` is present.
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
    @ConditionalOnMissingBean(PreRatchetServletFilter::class)
    public open fun preRatchetServletFilter(runtimeContext: SbobRuntimeContext): PreRatchetServletFilter = PreRatchetServletFilter(runtimeContext.gateController)

    @Bean
    @Conditional(SbobContextAvailableCondition::class)
    @ConditionalOnMissingBean(PreRatchetWebFilter::class)
    public open fun preRatchetWebFilter(runtimeContext: SbobRuntimeContext): PreRatchetWebFilter = PreRatchetWebFilter(runtimeContext.gateController)

    @Bean
    @Conditional(SbobContextAvailableCondition::class)
    @ConditionalOnMissingBean(ManagementChildTrafficGate::class)
    public open fun managementChildTrafficGate(runtimeContext: SbobRuntimeContext): ManagementChildTrafficGate = ManagementChildTrafficGate(runtimeContext.gateController)

    @Bean
    @Conditional(SbobContextAvailableCondition::class)
    @ConditionalOnMissingBean(MessageListenerDeferralBeanPostProcessor::class)
    public open fun messageListenerDeferralBeanPostProcessor(runtimeContext: SbobRuntimeContext): MessageListenerDeferralBeanPostProcessor =
        MessageListenerDeferralBeanPostProcessor(runtimeContext.gateController)

    @Bean
    @Conditional(SbobContextAvailableCondition::class)
    @ConditionalOnMissingBean(SbobStageK1RatchetListener::class)
    public open fun sbobStageK1RatchetListener(runtimeContext: SbobRuntimeContext): SbobStageK1RatchetListener = SbobStageK1RatchetListener(runtimeContext)

    @Bean
    @Conditional(SbobContextAvailableCondition::class)
    @ConditionalOnMissingBean(SbobEnclaveDispatcher::class)
    public open fun sbobEnclaveDispatcher(runtimeContext: SbobRuntimeContext): SbobEnclaveDispatcher = SbobEnclaveDispatcher(runtimeContext)
}
