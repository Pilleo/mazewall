package io.mazewall.sbob.spring

import io.mazewall.sbob.runtime.PreRatchetGateController
import org.springframework.beans.factory.config.BeanPostProcessor
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType
import java.util.Collections

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Explicit contract for messaging listener containers whose automatic startup must be deferred
 * until Stage K1 `TSYNC` kernel confinement finishes.
 */
public interface DeferrableMessageListenerContainer {
    public fun isAutoStartupEnabled(): Boolean

    public fun disableAutoStartup()

    public fun startContainer()
}

/**
 * Disables automatic startup on `*MessageListenerContainer` and
 * [DeferrableMessageListenerContainer] beans during Phase 0 and schedules their startup on
 * [PreRatchetGateController.deferUntilReleased].
 */
public class MessageListenerDeferralBeanPostProcessor(
    private val gateController: PreRatchetGateController,
) : BeanPostProcessor {
    private val deferredNames: MutableList<String> = Collections.synchronizedList(mutableListOf())

    /** Returns an immutable snapshot of bean names whose startup was deferred until Stage K1. */
    public fun deferredBeanNames(): List<String> = synchronized(deferredNames) { deferredNames.toList() }

    override fun postProcessBeforeInitialization(
        bean: Any,
        beanName: String,
    ): Any {
        if (bean is DeferrableMessageListenerContainer) {
            if (bean.isAutoStartupEnabled()) {
                bean.disableAutoStartup()
                deferredNames.add(beanName)
                gateController.deferUntilReleased { bean.startContainer() }
            }
        } else if (bean.javaClass.simpleName.endsWith(CONTAINER_SUFFIX)) {
            deferConventionalContainer(bean, beanName)
        }
        return bean
    }

    private fun deferConventionalContainer(
        bean: Any,
        beanName: String,
    ) {
        val lookup = MethodHandles.publicLookup()
        val cls = bean.javaClass
        val isAuto = findVirtualOrNull(lookup, cls, "isAutoStartup", MethodType.methodType(Boolean::class.javaPrimitiveType))
        val setAuto = findVirtualOrNull(lookup, cls, "setAutoStartup", MethodType.methodType(Void.TYPE, Boolean::class.javaPrimitiveType))
        val start = findVirtualOrNull(lookup, cls, "start", MethodType.methodType(Void.TYPE))
        if (isAuto != null && setAuto != null && start != null) {
            val enabled = isAuto.invoke(bean) as Boolean
            if (enabled) {
                setAuto.invoke(bean, false)
                deferredNames.add(beanName)
                gateController.deferUntilReleased { start.invoke(bean) }
            }
        }
    }

    private fun findVirtualOrNull(
        lookup: MethodHandles.Lookup,
        targetClass: Class<*>,
        name: String,
        methodType: MethodType,
    ): MethodHandle? = runCatching { lookup.findVirtual(targetClass, name, methodType) }.getOrNull()

    private companion object {
        const val CONTAINER_SUFFIX = "MessageListenerContainer"
    }
}
