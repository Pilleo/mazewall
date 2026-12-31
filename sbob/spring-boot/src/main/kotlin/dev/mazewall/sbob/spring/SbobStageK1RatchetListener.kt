package dev.mazewall.sbob.spring

import dev.mazewall.sbob.adapters.internal.SpringLoggingConfigAnalyzer
import dev.mazewall.sbob.agent.SbobAgent
import dev.mazewall.sbob.runtime.JvmRuntimeFlagValidator
import dev.mazewall.sbob.runtime.SbobKernelLockdown
import dev.mazewall.sbob.runtime.StageK1Receipt
import dev.mazewall.sbob.runtime.StageK1Request
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.springframework.boot.context.event.ApplicationReadyEvent
import org.springframework.context.ApplicationContext
import org.springframework.context.ApplicationListener
import org.springframework.core.Ordered
import org.springframework.core.env.ConfigurableEnvironment
import org.springframework.core.env.EnumerablePropertySource
import org.springframework.core.env.Environment
import java.util.LinkedHashMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Root-context Stage K1 steady-state kernel ratchet running at [Ordered.HIGHEST_PRECEDENCE] on
 * [ApplicationReadyEvent] so `CommandLineRunner`/`ApplicationRunner` setup and WebServer port
 * binds complete under Stage K0, while Stage K1 lockdown engages strictly before Spring Boot
 * transitions `ReadinessState.ACCEPTING_TRAFFIC`.
 *
 * **Accept-window note:** Spring Boot starts embedded web servers and binds listening sockets
 * during `refresh()` *before* [ApplicationReadyEvent] is published. Connections accepted during
 * the brief window between socket bind and completion of Stage K1 `TSYNC` execute under Stage K0
 * privileges (for example, `NET_BIND_LISTEN` and Stage K0 write paths). Deployments requiring
 * zero pre-ratchet traffic must gate ingress upstream until readiness (`ACCEPTING_TRAFFIC`) is
 * reached.
 */
public class SbobStageK1RatchetListener(
    private val runtimeContext: SbobRuntimeContext,
    private val envVarsProvider: () -> Map<String, String> = { System.getenv() },
) : ApplicationListener<ApplicationReadyEvent>,
    Ordered {
    override fun getOrder(): Int = Ordered.HIGHEST_PRECEDENCE

    override fun onApplicationEvent(event: ApplicationReadyEvent) {
        if (event.applicationContext.parent != null) {
            return
        }
        val _ = ratchetRootContext(event.applicationContext)
    }

    /** Executes idempotent ADR-001 Stage K1 lockdown against [context]. */
    public fun ratchetRootContext(context: ApplicationContext): StageK1Receipt {
        var delegatedToAgent = false
        return try {
            val activeProfiles = context.environment.activeProfiles.toList()
            val envProps = extractLoggingOverrideProperties(context.environment)
            val envVars = envVarsProvider()
            val classLoader =
                context.classLoader
                    ?: Thread.currentThread().contextClassLoader
                    ?: ClassLoader.getSystemClassLoader()
            if (runtimeContext.delegatingAgentStateOrNull() != null) {
                if (envVars != System.getenv()) {
                    JvmRuntimeFlagValidator.validateEnvironment(
                        profile = runtimeContext.profile,
                        activeProfiles = activeProfiles,
                        properties = envProps,
                        envVars = envVars,
                        writableOverridePaths = runtimeContext.writableOverridePaths,
                    )
                }
                delegatedToAgent = true
                SbobAgent.engageSteadyState(activeProfiles, envProps, classLoader)
            } else {
                engageLocally(activeProfiles, envProps, envVars, classLoader)
            }
        } catch (ex: SbobFailureException) {
            if (delegatedToAgent && !runtimeContext.haltOnFailure) {
                throw ex
            }
            handleRatchetFailure(ex)
        } catch (
            // SUPPRESSION-RATIONALE: [host-boundary] Fail-closed Stage K1 ratchet listener must halt JVM on unexpected Throwables when haltOnFailure is true and propagate Errors when false.
            @Suppress("TooGenericExceptionCaught") ex: Throwable,
        ) {
            handleUnexpectedRatchetFailure(ex)
        }
    }

    private fun engageLocally(
        activeProfiles: List<String>,
        envProps: Map<String, String>,
        envVars: Map<String, String>,
        classLoader: ClassLoader,
    ): StageK1Receipt =
        runtimeContext.getOrEngageStageK1 {
            SbobKernelLockdown.engageStageK1(
                StageK1Request(
                    profile = runtimeContext.profile,
                    activeProfiles = activeProfiles,
                    environmentProperties = envProps,
                    envVars = envVars,
                    writableOverridePaths = runtimeContext.writableOverridePaths,
                    procFdInfoDir = runtimeContext.procFdInfoDir,
                    phase0ClassInitializer = { internalName -> initializePhase0Class(internalName, classLoader) },
                ),
                runtimeContext.backend,
            )
        }

    private fun initializePhase0Class(
        internalName: String,
        classLoader: ClassLoader,
    ) {
        try {
            Class.forName(internalName.replace('/', '.'), true, classLoader)
        } catch (ex: ClassNotFoundException) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Phase-0 pre-init class not found: $internalName",
                cause = ex,
            )
        }
    }

    private fun extractLoggingOverrideProperties(environment: Environment): Map<String, String> {
        val collected = LinkedHashMap<String, String>()
        for (key in SpringLoggingConfigAnalyzer.loggingOverrideKeys) {
            readPropertySafe(environment, key)?.let { collected[key] = it }
        }
        if (environment is ConfigurableEnvironment) {
            collectEnumerableOverrides(environment, collected)
        }
        return collected
    }

    private fun collectEnumerableOverrides(
        environment: ConfigurableEnvironment,
        collected: MutableMap<String, String>,
    ) {
        for (source in environment.propertySources) {
            if (source !is EnumerablePropertySource<*>) {
                continue
            }
            for (name in source.propertyNames) {
                if (name !in collected && SpringLoggingConfigAnalyzer.isLoggingOverrideKey(name)) {
                    readPropertySafe(environment, name)?.let { collected[name] = it }
                }
            }
        }
    }

    private fun readPropertySafe(
        environment: Environment,
        key: String,
    ): String? =
        try {
            environment.getProperty(key)
        } catch (_: IllegalArgumentException) {
            if (environment.containsProperty(key)) "<unresolved-placeholder:$key>" else null
        }

    private fun handleUnexpectedRatchetFailure(ex: Throwable): Nothing {
        if (!runtimeContext.haltOnFailure && ex is Error) {
            throw ex
        }
        handleRatchetFailure(
            SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Unexpected Stage K1 ratchet failure: ${ex.message ?: ex.javaClass.simpleName}",
                cause = ex,
            ),
        )
    }

    private fun handleRatchetFailure(ex: SbobFailureException): Nothing {
        System.err.println("[${ex.exitCode.name} (${ex.exitCode.code})] ${ex.message.orEmpty()}")
        if (runtimeContext.haltOnFailure) {
            Runtime.getRuntime().halt(ex.exitCode.code)
        }
        throw ex
    }
}
