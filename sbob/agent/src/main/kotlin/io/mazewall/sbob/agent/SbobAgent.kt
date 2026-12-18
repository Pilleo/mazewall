package io.mazewall.sbob.agent

import io.mazewall.sbob.agent.internal.DryRunKernelBackend
import io.mazewall.sbob.agent.internal.RuntimeDiagnosticsProbe
import io.mazewall.sbob.core.VerifiedSealBundle
import io.mazewall.sbob.runtime.ArchiveLayoutDetector
import io.mazewall.sbob.runtime.BytecodeGuardEngine
import io.mazewall.sbob.runtime.JvmRuntimeFlagValidator
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.PreRatchetGateController
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.runtime.StageK0Receipt
import io.mazewall.sbob.runtime.StageK0Request
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.lang.instrument.Instrumentation
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Snapshot of verified seal state, Stage K0 receipt, and shared traffic gate held after `premain`. */
public data class AgentRuntimeState(
    public val bundle: VerifiedSealBundle,
    public val options: AgentOptions,
    public val stageK0Receipt: StageK0Receipt,
    public val gateController: PreRatchetGateController,
)

/**
 * HotSpot `-javaagent` entry point verifying Leyden/AppCDS exclusions before bootstrap injection,
 * validating the sealed archive in memory, engaging Stage K0 kernel confinement, and registering
 * [SbobClassFileTransformer].
 */
public object SbobAgent {
    @Volatile
    private var activeStateRef: AgentRuntimeState? = null

    /** Returns the initialized [AgentRuntimeState], or `null` if the agent is not active. */
    public fun activeState(): AgentRuntimeState? = activeStateRef

    /** Clears held agent state cleanly for isolated unit testing. */
    internal fun resetForTesting() {
        activeStateRef = null
    }

    /** Standard HotSpot `-javaagent` `premain` entry point. */
    @JvmStatic
    public fun premain(
        agentArgs: String?,
        instrumentation: Instrumentation,
    ) {
        val options = parseOrHalt(agentArgs) ?: return
        val vmArgs = RuntimeDiagnosticsProbe.captureVmArguments()
        val earlyInput =
            StartupFlagCheckInput(
                vmArgs = vmArgs,
                systemProperties = RuntimeDiagnosticsProbe.readSystemProperties(),
                writableOverridePaths = options.writableOverridePaths,
                diagnosticFlags = RuntimeDiagnosticsProbe.readHotSpotDiagnosticFlags(),
            )
        try {
            initializeInProcess(
                options = options,
                instrumentation = instrumentation,
                flagInput = earlyInput,
                backend = null,
                installNativeLibraryGuard = true,
            )
        } catch (ex: SbobFailureException) {
            handleFailure(ex, options.haltOnFailure)
        }
    }

    /**
     * Executes deterministic fail-closed initialization in-process for testing or live `premain`.
     */
    public fun initializeInProcess(
        options: AgentOptions,
        instrumentation: Instrumentation,
        flagInput: StartupFlagCheckInput,
        backend: KernelEnforcementBackend? = null,
        installNativeLibraryGuard: Boolean = false,
    ): AgentRuntimeState {
        val forbiddenCache = flagInput.vmArgs.firstOrNull(JvmRuntimeFlagValidator::isForbiddenCacheFlag)
        if (forbiddenCache != null) {
            throw SbobFailureException(
                ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG,
                "Forbidden HotSpot Leyden AOT Cache or AppCDS flag detected prior to bootstrap injection: '$forbiddenCache'",
            )
        }

        appendSelfJarToBootstrap(instrumentation)

        val rawClasspath =
            options.classpathOverride
                ?: flagInput.systemProperties["java.class.path"]
                ?: System.getProperty("java.class.path", "")
        val bundle = ArchiveLayoutDetector.loadAndVerifyFromClasspath(rawClasspath, options.requireReadOnlyMountOverride)
        if (installNativeLibraryGuard) {
            io.mazewall.sbob.runtime.NativeLibraryLoadGuard.install(
                io.mazewall.sbob.runtime.NativeLibraryGuardPolicy
                    .fromProfile(bundle.jvmProfile),
            )
        }
        val effectiveFlagInput = flagInput.copy(springPropertiesContent = bundle.springPropertiesContent)
        val effectiveBackend =
            backend
                ?: when (options.kernelMode) {
                    KernelMode.ENFORCE -> SbobKernelLockdown.defaultBackend()
                    KernelMode.DRY_RUN -> DryRunKernelBackend()
                }
        val k0Receipt =
            SbobKernelLockdown.engageStageK0(
                StageK0Request(
                    profile = bundle.jvmProfile,
                    flagInput = effectiveFlagInput,
                    writableOverridePaths = options.writableOverridePaths,
                ),
                effectiveBackend,
            )

        val guardEngine = BytecodeGuardEngine(bundle)
        val transformer = SbobClassFileTransformer(guardEngine, SbobAgent::class.java.classLoader)
        instrumentation.addTransformer(transformer, false)

        val runtimeState =
            AgentRuntimeState(
                bundle = bundle,
                options = options,
                stageK0Receipt = k0Receipt,
                gateController = PreRatchetGateController(),
            )
        activeStateRef = runtimeState
        return runtimeState
    }

    private fun parseOrHalt(agentArgs: String?): AgentOptions? =
        try {
            AgentOptions.parse(agentArgs)
        } catch (ex: SbobFailureException) {
            handleFailure(ex, haltOnFailure = true)
            null
        }

    private fun handleFailure(
        ex: SbobFailureException,
        haltOnFailure: Boolean,
    ) {
        System.err.println("[${ex.exitCode.name} (${ex.exitCode.code})] ${ex.message.orEmpty()}")
        if (haltOnFailure) {
            Runtime.getRuntime().halt(ex.exitCode.code)
        }
        throw ex
    }

    private fun appendSelfJarToBootstrap(instrumentation: Instrumentation) {
        SbobAgent::class.java
            .takeIf { it.classLoader != null }
            ?.protectionDomain
            ?.codeSource
            ?.location
            ?.takeIf { it.protocol == "file" }
            ?.let { loc -> runCatching { Path.of(loc.toURI()) }.getOrNull() }
            ?.takeIf { Files.isRegularFile(it) && it.fileName.toString().endsWith(".jar") }
            ?.let { path -> instrumentation.appendToBootstrapClassLoaderSearch(JarFile(path.toFile())) }
    }
}
