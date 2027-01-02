package dev.mazewall.sbob.agent

import dev.mazewall.sbob.agent.internal.DryRunKernelBackend
import dev.mazewall.sbob.agent.internal.JdkNativeLoadCalleeTransformer
import dev.mazewall.sbob.agent.internal.RuntimeDiagnosticsProbe
import dev.mazewall.sbob.core.VerifiedSealBundle
import dev.mazewall.sbob.runtime.ArchiveLayoutDetector
import dev.mazewall.sbob.runtime.BytecodeGuardEngine
import dev.mazewall.sbob.runtime.ContainedThreadEnclaveExecutor
import dev.mazewall.sbob.runtime.DryRunEnclaveExecutor
import dev.mazewall.sbob.runtime.JvmRuntimeFlagValidator
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.runtime.NativeLibraryGuardPolicy
import dev.mazewall.sbob.runtime.NativeLibraryLoadGuard
import dev.mazewall.sbob.runtime.SbobEnclaveRunner
import dev.mazewall.sbob.runtime.SbobKernelLockdown
import dev.mazewall.sbob.runtime.SbobObservationRecorder
import dev.mazewall.sbob.runtime.StageK0Receipt
import dev.mazewall.sbob.runtime.StageK0Request
import dev.mazewall.sbob.runtime.StageK1Receipt
import dev.mazewall.sbob.runtime.StageK1Request
import dev.mazewall.sbob.runtime.StartupFlagCheckInput
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.lang.foreign.SymbolLookup
import java.lang.instrument.Instrumentation
import java.lang.instrument.UnmodifiableClassException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.concurrent.Callable
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
    private val detachActionRef = AtomicReference<(() -> Unit)?>(null)

    internal fun backend(): KernelEnforcementBackend = backendRef.get()

    internal fun setBackend(effectiveBackend: KernelEnforcementBackend) {
        backendRef.set(effectiveBackend)
    }

    internal fun setDetachAction(action: () -> Unit) {
        detachActionRef.set(action)
    }

    internal fun detach() {
        detachActionRef.getAndSet(null)?.invoke()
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
    private val initializing = AtomicBoolean(false)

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
        val state = requireActiveState()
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
                        phase0ClassInitializer = { internalName -> loadPhase0Class(internalName, loader) },
                    ),
                    state.backend(),
                )
            }
        } catch (ex: SbobFailureException) {
            handleFailure(ex, state.options.haltOnFailure)
            throw ex
        } catch (
            // SUPPRESSION-RATIONALE: [host-boundary] Fail-closed Stage K1 boundary must halt JVM on fatal Errors when haltOnFailure is true and propagate them otherwise.
            @Suppress("TooGenericExceptionCaught") ex: Error,
        ) {
            if (state.options.haltOnFailure) {
                logFatalErrorBeforeHalt(ex)
                Runtime.getRuntime().halt(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE.code)
            }
            throw ex
        } catch (
            // SUPPRESSION-RATIONALE: [host-boundary] Fail-closed Stage K1 boundary wraps unexpected non-Error Throwables and halts JVM when haltOnFailure is true.
            @Suppress("TooGenericExceptionCaught") ex: Throwable,
        ) {
            wrapAndHandleUnexpectedSteadyStateFailure(ex, state.options.haltOnFailure)
        }
    }

    private fun loadPhase0Class(
        internalName: String,
        loader: ClassLoader,
    ) {
        try {
            val _ = Class.forName(internalName.replace('/', '.'), true, loader)
        } catch (ex: ClassNotFoundException) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Missing Phase-0 pre-init class '$internalName'",
                cause = ex,
            )
        }
    }

    private fun requireActiveState(): AgentRuntimeState =
        activeStateRef.get()
            ?: throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "SbobAgent is not active; cannot engage Stage K1 steady-state confinement",
            )

    private fun wrapAndHandleUnexpectedSteadyStateFailure(
        ex: Throwable,
        haltOnFailure: Boolean,
    ): Nothing {
        val wrapped =
            SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Unexpected Stage K1 steady-state failure: ${ex.message ?: ex.javaClass.simpleName}",
                cause = ex,
            )
        handleFailure(wrapped, haltOnFailure)
        throw wrapped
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
        activeStateRef.getAndSet(null)?.detach()
        removeRegisteredObserveHook()
        premainLocked.set(false)
        initializing.set(false)
    }

    internal fun currentObserveShutdownHookForTesting(): Thread? = observeShutdownHookRef.get()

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
            withInitializationClaim {
                val isBootstrapLoaded = SbobAgent::class.java.classLoader == null
                val state =
                    bootstrapState(
                        options = options,
                        instrumentation = instrumentation,
                        flagInput = earlyInput,
                        backend = null,
                        installNativeLibraryGuard = isBootstrapLoaded,
                    )
                if (!activeStateRef.compareAndSet(null, state)) {
                    state.detach()
                    throw alreadyInitializedException()
                }
                premainLocked.set(true)
            }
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
    ): AgentRuntimeState =
        withInitializationClaim {
            val runtimeState =
                bootstrapState(
                    options = options,
                    instrumentation = instrumentation,
                    flagInput = flagInput,
                    backend = backend,
                    installNativeLibraryGuard = installNativeLibraryGuard,
                )
            if (!activeStateRef.compareAndSet(null, runtimeState)) {
                runtimeState.detach()
                throw alreadyInitializedException()
            }
            runtimeState
        }

    private fun <T> withInitializationClaim(block: () -> T): T {
        if (premainLocked.get() || activeStateRef.get() != null || !initializing.compareAndSet(false, true)) {
            throw alreadyInitializedException()
        }
        return try {
            if (premainLocked.get() || activeStateRef.get() != null) {
                throw alreadyInitializedException()
            }
            block()
        } finally {
            initializing.set(false)
        }
    }

    private fun alreadyInitializedException(): SbobFailureException =
        SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "SbobAgent is already initialized; refusing to overwrite active state",
        )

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
                state.detach()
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

        appendBootstrapJars(flagInput.vmArgs, instrumentation, strictJarRequirement = installNativeLibraryGuard)

        val rawClasspath =
            options.classpathOverride
                ?: flagInput.systemProperties["java.class.path"]
                ?: System.getProperty("java.class.path", "")
        val (detectedLayout, detectedRoot) = ArchiveLayoutDetector.detectFromClasspath(rawClasspath)
        val bundle = ArchiveLayoutDetector.loadAndVerify(detectedLayout, detectedRoot, options.requireReadOnlyMountOverride)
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
            installAndInstrumentNativeLoadGuard(bundle, observeRecorder, instrumentation)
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
                sealedRootPath = detectedRoot,
            )
        instrumentation.addTransformer(transformer, true)
        val observeHook =
            try {
                registerObserveShutdownHook(options.observeReportPath, observeRecorder)
            } catch (
                // SUPPRESSION-RATIONALE: [host-boundary] Roll back registered transformer on any failure, including Errors, before rethrowing.
                @Suppress("TooGenericExceptionCaught") ex: Throwable,
            ) {
                instrumentation.removeTransformer(transformer)
                throw ex
            }

        return AgentRuntimeState(
            bundle = bundle,
            options = options,
            stageK0Receipt = k0Receipt,
            observationRecorder = observeRecorder,
        ).also { state ->
            state.setBackend(effectiveBackend)
            state.setDetachAction {
                instrumentation.removeTransformer(transformer)
                if (observeHook != null && observeShutdownHookRef.compareAndSet(observeHook, null)) {
                    removeShutdownHookSafely(observeHook)
                }
            }
        }
    }

    private fun installAndInstrumentNativeLoadGuard(
        bundle: VerifiedSealBundle,
        observeRecorder: SbobObservationRecorder?,
        instrumentation: Instrumentation,
    ) {
        NativeLibraryLoadGuard.install(
            NativeLibraryGuardPolicy.fromProfile(bundle.jvmProfile),
            observeRecorder = observeRecorder,
        )
        retransformJdkNativeLoadCallees(instrumentation)
    }

    internal fun retransformJdkNativeLoadCallees(instrumentation: Instrumentation) {
        val calleeTransformer = JdkNativeLoadCalleeTransformer()
        instrumentation.addTransformer(calleeTransformer, true)
        try {
            instrumentation.retransformClasses(Runtime::class.java, SymbolLookup::class.java)
        } catch (ex: UnmodifiableClassException) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Failed to instrument JDK native library loading callees: ${ex.message.orEmpty()}",
                cause = ex,
            )
        } finally {
            instrumentation.removeTransformer(calleeTransformer)
        }
    }

    private fun registerObserveShutdownHook(
        reportPath: Path?,
        recorder: SbobObservationRecorder?,
    ): Thread? {
        if (reportPath == null || recorder == null) {
            return null
        }
        val hook =
            Thread.ofPlatform().name("sbob-observe-report-writer").unstarted {
                try {
                    writeObserveReportNoFollow(reportPath, recorder.toReportJson())
                } catch (ex: IOException) {
                    System.err.println("[SBOB-AGENT OBSERVE] Failed to write observe report '$reportPath': ${ex.message.orEmpty()}")
                }
            }
        removeRegisteredObserveHook()
        Runtime.getRuntime().addShutdownHook(hook)
        observeShutdownHookRef.set(hook)
        return hook
    }

    internal fun writeObserveReportNoFollow(
        reportPath: Path,
        reportJson: String,
    ) {
        reportPath.parent?.let(::ensureSafeReportParent)
        if (Files.isSymbolicLink(reportPath)) {
            throw IOException("Refusing to overwrite symlinked observe report: $reportPath")
        }
        Files.writeString(
            reportPath,
            reportJson,
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE,
            StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE,
            LinkOption.NOFOLLOW_LINKS,
        )
    }

    private fun ensureSafeReportParent(parent: Path) {
        val absoluteParent = parent.toAbsolutePath()
        verifyAncestorsNoFollow(absoluteParent, requireExisting = false)
        Files.createDirectories(absoluteParent)
        verifyAncestorsNoFollow(absoluteParent, requireExisting = true)
    }

    private fun verifyAncestorsNoFollow(
        absoluteParent: Path,
        requireExisting: Boolean,
    ) {
        var current: Path? = absoluteParent.root
        for (index in 0 until absoluteParent.nameCount) {
            val segment = absoluteParent.getName(index)
            current = if (current == null) segment else current.resolve(segment)
            if (Files.isSymbolicLink(current)) {
                throw IOException("Refusing to write observe report under symlinked directory: $current")
            }
            val mustBeDir = requireExisting || Files.exists(current, LinkOption.NOFOLLOW_LINKS)
            if (mustBeDir && !Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                throw IOException("Observe report parent is not a non-symlink directory: $current")
            }
        }
    }

    private fun removeRegisteredObserveHook() {
        val hook = observeShutdownHookRef.getAndSet(null) ?: return
        removeShutdownHookSafely(hook)
    }

    private fun removeShutdownHookSafely(hook: Thread) {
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

    private fun logFatalErrorBeforeHalt(err: Error) {
        try {
            val causeSuffix =
                err.cause?.let { c -> " (caused by ${c.javaClass.name}: ${c.message.orEmpty()})" }.orEmpty()
            System.err.println(
                "[${ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE.name} (${ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE.code})] " +
                    "${err.javaClass.name}: ${err.message.orEmpty()}$causeSuffix",
            )
        } catch (
            // SUPPRESSION-RATIONALE: [host-boundary] Best-effort stderr diagnostic immediately before JVM halt must not suppress halt(12).
            @Suppress("TooGenericExceptionCaught") _: Throwable,
        ) {
            Runtime.getRuntime().halt(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE.code)
        }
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

    private fun appendBootstrapJars(
        vmArgs: List<String>,
        instrumentation: Instrumentation,
        strictJarRequirement: Boolean,
    ) {
        try {
            SbobPremain.appendRequiredBootstrapJars(vmArgs, instrumentation, strictJarRequirement, "haltOnFailure=false")
        } catch (ex: IllegalStateException) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                ex.message ?: "Failed to append required bootstrap JARs",
                cause = ex,
            )
        }
        if (strictJarRequirement) {
            verifyGuardOnBootstrapLoader()
        }
    }

    internal fun verifyGuardOnBootstrapLoader() {
        val guardClass =
            try {
                Class.forName("dev.mazewall.sbob.runtime.NativeLibraryLoadGuard", false, null)
            } catch (ex: ClassNotFoundException) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "NativeLibraryLoadGuard is not visible on the bootstrap classloader",
                    cause = ex,
                )
            }
        verifyGuardClassLoader(guardClass)
    }

    internal fun verifyGuardClassLoader(guardClass: Class<*>) {
        if (guardClass.classLoader != null) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "NativeLibraryLoadGuard loaded by ${guardClass.classLoader} instead of bootstrap classloader",
            )
        }
    }
}
