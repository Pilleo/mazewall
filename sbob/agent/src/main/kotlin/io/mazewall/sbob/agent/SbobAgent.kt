package io.mazewall.sbob.agent

import io.mazewall.sbob.agent.internal.DryRunKernelBackend
import io.mazewall.sbob.agent.internal.RuntimeDiagnosticsProbe
import io.mazewall.sbob.core.VerifiedSealBundle
import io.mazewall.sbob.runtime.ArchiveLayoutDetector
import io.mazewall.sbob.runtime.BytecodeGuardEngine
import io.mazewall.sbob.runtime.ContainedThreadEnclaveExecutor
import io.mazewall.sbob.runtime.DryRunEnclaveExecutor
import io.mazewall.sbob.runtime.JvmRuntimeFlagValidator
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.NativeLibraryGuardPolicy
import io.mazewall.sbob.runtime.NativeLibraryLoadGuard
import io.mazewall.sbob.runtime.SbobEnclaveRunner
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.runtime.SbobObservationRecorder
import io.mazewall.sbob.runtime.StageK0Receipt
import io.mazewall.sbob.runtime.StageK0Request
import io.mazewall.sbob.runtime.StageK1Receipt
import io.mazewall.sbob.runtime.StageK1Request
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.lang.instrument.Instrumentation
import java.net.URISyntaxException
import java.net.URL
import java.nio.charset.StandardCharsets
import java.nio.file.FileSystemNotFoundException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Snapshot of verified seal state and Stage K0/K1 receipts held after `premain`. */
public data class AgentRuntimeState(
    public val bundle: VerifiedSealBundle,
    public val options: AgentOptions,
    public val stageK0Receipt: StageK0Receipt,
    public val observationRecorder: SbobObservationRecorder? = null,
) {
    private val backendRef = AtomicReference<KernelEnforcementBackend>(DryRunKernelBackend())
    private val stageK1ReceiptRef = AtomicReference<StageK1Receipt?>(null)
    private val stageK1Lock = Any()
    private val enclaveRunnerRef = AtomicReference<SbobEnclaveRunner?>(null)

    internal fun backend(): KernelEnforcementBackend = backendRef.get()

    internal fun setBackend(effectiveBackend: KernelEnforcementBackend) {
        backendRef.set(effectiveBackend)
    }

    /** Returns the completed Stage K1 steady-state receipt, or `null` if Stage K1 has not run. */
    public fun stageK1Receipt(): StageK1Receipt? = stageK1ReceiptRef.get()

    internal fun getOrEngageStageK1(action: () -> StageK1Receipt): StageK1Receipt {
        stageK1ReceiptRef.get()?.let { return it }
        synchronized(stageK1Lock) {
            stageK1ReceiptRef.get()?.let { return it }
            val receipt = action()
            stageK1ReceiptRef.set(receipt)
            return receipt
        }
    }

    internal fun enclaveRunner(): SbobEnclaveRunner {
        enclaveRunnerRef.get()?.let { return it }
        val executor =
            if (options.kernelMode == KernelMode.ENFORCE && backendRef.get() !is DryRunKernelBackend) {
                ContainedThreadEnclaveExecutor()
            } else {
                DryRunEnclaveExecutor()
            }
        val created =
            SbobEnclaveRunner(
                profile = bundle.jvmProfile,
                executor = executor,
                preExecutionCheck = {
                    if (stageK1Receipt() == null) {
                        throw SbobFailureException(
                            ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                            "Stage K1 steady-state ratchet has not completed; refusing scoped enclave dispatch",
                        )
                    }
                },
            )
        enclaveRunnerRef.compareAndSet(null, created)
        return checkNotNull(enclaveRunnerRef.get())
    }
}

/**
 * HotSpot `-javaagent` entry point verifying Leyden/AppCDS exclusions before bootstrap injection,
 * validating the sealed archive in memory, engaging Stage K0 kernel confinement, and registering
 * [SbobClassFileTransformer].
 */
public object SbobAgent {
    private val activeStateRef = AtomicReference<AgentRuntimeState?>(null)
    private val premainLocked = AtomicBoolean(false)
    private val observeShutdownHookRef = AtomicReference<Thread?>(null)

    /** Returns the initialized [AgentRuntimeState], or `null` if the agent is not active. */
    public fun activeState(): AgentRuntimeState? = activeStateRef.get()

    /** Returns the completed Stage K1 steady-state receipt when active, or `null` otherwise. */
    @JvmStatic
    public fun stageK1Receipt(): StageK1Receipt? = activeStateRef.get()?.stageK1Receipt()

    /**
     * Engages the idempotent Stage K1 steady-state kernel ratchet against the active agent state.
     * Pre-initializes declared Phase-0 classes using [classLoader] prior to locking down Seccomp/Landlock.
     */
    @JvmStatic
    @JvmOverloads
    public fun engageSteadyState(
        activeProfiles: List<String> = emptyList(),
        environmentProperties: Map<String, String> = emptyMap(),
        classLoader: ClassLoader? = Thread.currentThread().contextClassLoader,
    ): StageK1Receipt {
        val state =
            activeStateRef.get()
                ?: throw SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "SbobAgent is not active; cannot engage Stage K1 steady-state confinement",
                )
        return try {
            state.getOrEngageStageK1 {
                val loader = classLoader ?: ClassLoader.getSystemClassLoader()
                SbobKernelLockdown.engageStageK1(
                    StageK1Request(
                        profile = state.bundle.jvmProfile,
                        activeProfiles = activeProfiles,
                        environmentProperties = environmentProperties,
                        envVars = System.getenv(),
                        writableOverridePaths = state.options.writableOverridePaths,
                        phase0ClassInitializer = { internalName ->
                            Class.forName(internalName.replace('/', '.'), true, loader)
                        },
                    ),
                    state.backend(),
                )
            }
        } catch (ex: SbobFailureException) {
            handleFailure(ex, state.options.haltOnFailure)
            throw ex
        }
    }

    /**
     * Best-effort convenience wrapper invoking [engageSteadyState] when [SbobAgent] is active.
     * Returns `true` if Stage K1 is engaged, or `false` when the agent is inactive.
     */
    @JvmStatic
    public fun enterSteadyState(): Boolean {
        if (activeStateRef.get() == null) {
            return false
        }
        val _ = engageSteadyState()
        return true
    }

    /**
     * Dispatches [action] inside the thread-local confinement enclave for declared [entrypointId].
     * Fails closed when [SbobAgent] is inactive, Stage K1 has not completed, or [entrypointId] is undeclared.
     */
    @JvmStatic
    public fun <T> executeEnclave(
        entrypointId: String,
        action: Callable<T>,
    ): T {
        val state =
            activeStateRef.get()
                ?: throw SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "SbobAgent is not active; cannot dispatch scoped enclave '$entrypointId'",
                )
        return state.enclaveRunner().execute(entrypointId, action)
    }

    /** Clears held agent state cleanly for isolated unit testing. */
    internal fun resetForTesting() {
        removeRegisteredObserveHook()
        activeStateRef.set(null)
        premainLocked.set(false)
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
                envVars = System.getenv(),
            )
        try {
            if (premainLocked.get() || activeStateRef.get() != null) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "SbobAgent is already initialized",
                )
            }
            val state =
                bootstrapState(
                    options = options,
                    instrumentation = instrumentation,
                    flagInput = earlyInput,
                    backend = null,
                    installNativeLibraryGuard = true,
                )
            if (!activeStateRef.compareAndSet(null, state)) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "SbobAgent is already initialized; refusing to overwrite active state",
                )
            }
            premainLocked.set(true)
        } catch (ex: SbobFailureException) {
            handleFailure(ex, options.haltOnFailure)
        }
    }

    /**
     * Executes deterministic fail-closed initialization in-process for testing or live `premain`.
     * Refuses to overwrite an already-initialized or `premain`-locked agent state.
     */
    public fun initializeInProcess(
        options: AgentOptions,
        instrumentation: Instrumentation,
        flagInput: StartupFlagCheckInput,
        backend: KernelEnforcementBackend? = null,
        installNativeLibraryGuard: Boolean = false,
    ): AgentRuntimeState {
        if (premainLocked.get() || activeStateRef.get() != null) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "SbobAgent is already initialized; refusing to overwrite active state",
            )
        }
        val runtimeState =
            bootstrapState(
                options = options,
                instrumentation = instrumentation,
                flagInput = flagInput,
                backend = backend,
                installNativeLibraryGuard = installNativeLibraryGuard,
            )
        if (!activeStateRef.compareAndSet(null, runtimeState)) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "SbobAgent is already initialized; refusing to overwrite active state",
            )
        }
        return runtimeState
    }

    /**
     * Runs [block] with a scoped in-process [AgentRuntimeState] and clears only that exact state
     * on exit. Refuses to run when `premain` has locked agent state.
     */
    public fun <T> withInProcessState(
        options: AgentOptions,
        instrumentation: Instrumentation,
        flagInput: StartupFlagCheckInput,
        backend: KernelEnforcementBackend? = null,
        installNativeLibraryGuard: Boolean = false,
        block: (AgentRuntimeState) -> T,
    ): T {
        val state =
            initializeInProcess(
                options = options,
                instrumentation = instrumentation,
                flagInput = flagInput,
                backend = backend,
                installNativeLibraryGuard = installNativeLibraryGuard,
            )
        return try {
            block(state)
        } finally {
            if (activeStateRef.compareAndSet(state, null)) {
                removeRegisteredObserveHook()
            }
        }
    }

    private fun bootstrapState(
        options: AgentOptions,
        instrumentation: Instrumentation,
        flagInput: StartupFlagCheckInput,
        backend: KernelEnforcementBackend?,
        installNativeLibraryGuard: Boolean,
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
        val observeRecorder =
            if (options.kernelMode == KernelMode.OBSERVE) {
                System.err.println(
                    "[SBOB-AGENT OBSERVE] Staging observe-only mode active (kernel, bytecode, and native-load enforcement DISABLED)",
                )
                SbobObservationRecorder()
            } else {
                null
            }
        if (installNativeLibraryGuard) {
            NativeLibraryLoadGuard.install(
                NativeLibraryGuardPolicy.fromProfile(bundle.jvmProfile),
                observeRecorder = observeRecorder,
            )
        }
        val effectiveFlagInput = flagInput.copy(archiveProperties = bundle.archiveRuntimeProperties)
        val effectiveBackend =
            backend
                ?: when (options.kernelMode) {
                    KernelMode.ENFORCE -> SbobKernelLockdown.defaultBackend()
                    KernelMode.DRY_RUN, KernelMode.OBSERVE -> DryRunKernelBackend()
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
        val transformer =
            SbobClassFileTransformer(
                guardEngine = guardEngine,
                agentClassLoader = SbobAgent::class.java.classLoader,
                observeRecorder = observeRecorder,
            )
        instrumentation.addTransformer(transformer, false)
        registerObserveShutdownHook(options.observeReportPath, observeRecorder)

        return AgentRuntimeState(
            bundle = bundle,
            options = options,
            stageK0Receipt = k0Receipt,
            observationRecorder = observeRecorder,
        ).also { state ->
            state.setBackend(effectiveBackend)
        }
    }

    private fun registerObserveShutdownHook(
        reportPath: Path?,
        recorder: SbobObservationRecorder?,
    ) {
        if (reportPath == null || recorder == null) {
            return
        }
        val hook =
            Thread.ofPlatform().name("sbob-observe-report-writer").unstarted {
                try {
                    reportPath.parent?.let { Files.createDirectories(it) }
                    Files.writeString(reportPath, recorder.toReportJson(), StandardCharsets.UTF_8)
                } catch (ex: IOException) {
                    System.err.println("[SBOB-AGENT OBSERVE] Failed to write observe report '$reportPath': ${ex.message.orEmpty()}")
                }
            }
        removeRegisteredObserveHook()
        Runtime.getRuntime().addShutdownHook(hook)
        observeShutdownHookRef.set(hook)
    }

    private fun removeRegisteredObserveHook() {
        val hook = observeShutdownHookRef.getAndSet(null) ?: return
        try {
            Runtime.getRuntime().removeShutdownHook(hook)
        } catch (_: IllegalStateException) {
            // JVM shutdown is already in progress.
        }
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
            ?.let(::toLocalPathOrNull)
            ?.takeIf { Files.isRegularFile(it) && it.fileName.toString().endsWith(".jar") }
            ?.let { path ->
                // SUPPRESSION-RATIONALE: [host-boundary] Instrumentation.appendToBootstrapClassLoaderSearch takes ownership of the JarFile for the JVM lifetime.
                @Suppress("MissingUseCall")
                val jarFile = JarFile(path.toFile())
                instrumentation.appendToBootstrapClassLoaderSearch(jarFile)
            }
    }

    private fun toLocalPathOrNull(url: URL): Path? =
        try {
            Path.of(url.toURI())
        } catch (_: URISyntaxException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: FileSystemNotFoundException) {
            null
        }
}
