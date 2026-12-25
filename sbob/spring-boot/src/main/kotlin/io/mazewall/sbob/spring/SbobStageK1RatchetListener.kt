package io.mazewall.sbob.spring

import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.runtime.StageK1Receipt
import io.mazewall.sbob.runtime.StageK1Request
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.springframework.boot.context.event.ApplicationReadyEvent
import org.springframework.context.ApplicationContext
import org.springframework.context.ApplicationListener
import org.springframework.core.Ordered
import org.springframework.core.env.Environment
import java.util.LinkedHashMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Root-context Stage K1 steady-state kernel ratchet running at [Ordered.HIGHEST_PRECEDENCE] on
 * [ApplicationReadyEvent] so `CommandLineRunner`/`ApplicationRunner` setup and WebServer port
 * binds complete under Stage K0, while Stage K1 lockdown engages strictly before Spring Boot
 * transitions `ReadinessState.ACCEPTING_TRAFFIC`.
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
    public fun ratchetRootContext(context: ApplicationContext): StageK1Receipt =
        try {
            runtimeContext.getOrEngageStageK1 {
                val activeProfiles = context.environment.activeProfiles.toList()
                val envProps = extractLoggingOverrideProperties(context.environment)
                val classLoader = context.classLoader ?: Thread.currentThread().contextClassLoader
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
            }
        } catch (ex: SbobFailureException) {
            handleRatchetFailure(ex)
        } catch (
            // SUPPRESSION-RATIONALE: [host-boundary] Fail-closed Stage K1 ratchet listener must catch Errors and unexpected Throwables to halt JVM when haltOnFailure is true.
            @Suppress("TooGenericExceptionCaught") ex: Throwable,
        ) {
            handleRatchetFailure(
                SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "Unexpected Stage K1 ratchet failure: ${ex.message ?: ex.javaClass.simpleName}",
                    cause = ex,
                ),
            )
        }

    private fun extractLoggingOverrideProperties(environment: Environment): Map<String, String> {
        val collected = LinkedHashMap<String, String>()
        for (key in LOGGING_OVERRIDE_KEYS) {
            val value =
                try {
                    environment.getProperty(key)
                } catch (_: IllegalArgumentException) {
                    if (environment.containsProperty(key)) "<unresolved-placeholder:$key>" else null
                }
            if (value != null) {
                collected[key] = value
            }
        }
        return collected
    }

    private companion object {
        val LOGGING_OVERRIDE_KEYS =
            listOf(
                "logging.file.name",
                "logging.file.path",
                "LOGGING_FILE_NAME",
                "LOGGING_FILE_PATH",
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
