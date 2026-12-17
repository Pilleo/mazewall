package io.mazewall.sbob.spring

import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.runtime.StageK1Receipt
import io.mazewall.sbob.runtime.StageK1Request
import io.mazewall.sbob.schema.SbobFailureException
import org.springframework.context.ApplicationContext
import org.springframework.context.ApplicationListener
import org.springframework.context.event.ContextRefreshedEvent
import org.springframework.core.Ordered
import org.springframework.core.env.ConfigurableEnvironment
import org.springframework.core.env.EnumerablePropertySource
import java.util.LinkedHashMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Root-context Stage K1 steady-state kernel ratchet running at `Ordered.LOWEST_PRECEDENCE` on root
 * `ContextRefreshedEvent` so primary, separate management (`management.server.port`), and secondary
 * servers finish binding before Phase-0 capabilities drop and traffic gates release.
 */
public class SbobStageK1RatchetListener(
    private val runtimeContext: SbobRuntimeContext,
    private val envVarsProvider: () -> Map<String, String> = { System.getenv() },
) : ApplicationListener<ContextRefreshedEvent>,
    Ordered {
    override fun getOrder(): Int = Ordered.LOWEST_PRECEDENCE

    override fun onApplicationEvent(event: ContextRefreshedEvent) {
        if (event.applicationContext.parent != null) {
            return
        }
        ratchetRootContext(event.applicationContext)
    }

    /** Executes idempotent ADR-001 Stage K1 lockdown against [context] and releases traffic gates. */
    @Suppress("TooGenericExceptionCaught")
    public fun ratchetRootContext(context: ApplicationContext): StageK1Receipt {
        runtimeContext.stageK1Receipt()?.let { return it }
        val activeProfiles = context.environment.activeProfiles.toList()
        val envProps = extractEnvironmentProperties(context)
        val classLoader = context.classLoader ?: Thread.currentThread().contextClassLoader
        return try {
            val receipt =
                SbobKernelLockdown.engageStageK1(
                    StageK1Request(
                        profile = runtimeContext.profile,
                        activeProfiles = activeProfiles,
                        environmentProperties = envProps,
                        envVars = envVarsProvider(),
                        writableOverridePaths = runtimeContext.writableOverridePaths,
                        procFdInfoDir = runtimeContext.procFdInfoDir,
                        phase0ClassInitializer = { internalName ->
                            Class.forName(internalName.replace('/', '.'), true, classLoader)
                        },
                    ),
                    runtimeContext.backend,
                )
            runtimeContext.recordStageK1(receipt)
            runtimeContext.gateController.release()
            receipt
        } catch (ex: Throwable) {
            handleRatchetFailure(ex)
        }
    }

    private fun extractEnvironmentProperties(context: ApplicationContext): Map<String, String> {
        val configurable = context.environment as? ConfigurableEnvironment ?: return emptyMap()
        val collected = LinkedHashMap<String, String>()
        for (source in configurable.propertySources) {
            if (source is EnumerablePropertySource<*>) {
                for (name in source.propertyNames) {
                    val value = configurable.getProperty(name)
                    if (value != null) {
                        collected[name] = value
                    }
                }
            }
        }
        return collected
    }

    private fun handleRatchetFailure(ex: Throwable): Nothing {
        runtimeContext.gateController.fail(ex)
        if (ex is SbobFailureException) {
            System.err.println("[${ex.exitCode.name} (${ex.exitCode.code})] ${ex.message.orEmpty()}")
            if (runtimeContext.haltOnFailure) {
                Runtime.getRuntime().halt(ex.exitCode.code)
            }
        }
        throw ex
    }
}
