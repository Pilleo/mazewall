package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.KernelCapability
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.OperationPolicyDocument
import io.mazewall.enforcer.api.PlatformProvider
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.TrustedPolicyReview
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.internal.execution.ConfinedHelperConfiguration
import io.mazewall.enforcer.internal.execution.DirectResolutionCapture
import io.mazewall.enforcer.internal.execution.FrozenStackScoping
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.RuntimeSnapshot
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.syscall.NativeArg
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile
import javax.tools.ToolProvider

internal class NoSuppressionFatal : Error("suppression-disabled original fatal", null, false, true)

internal enum class DirectBindingMismatch { DIGEST, GENERATION }

internal enum class DirectBindingRefusalCase(
    val adapter: OperationAdapter,
    val identity: Map<String, String>,
    val expectedMessage: String,
    val expectedValidationPermits: Int,
    val abi2: Boolean = false,
    val writeGrant: Boolean = false,
    val strictJar: Boolean = false,
    val mismatch: DirectBindingMismatch? = null,
    val checkMissing: Boolean = false,
    val checkInherited: Boolean = false,
) {
    SPRING(OperationAdapter.SPRING_METHOD, mapOf("beanName" to "bean", "className" to "fixture.Other", "methodDescriptor" to "call()I"), "Failed requirement.", 1),
    INHERITED(OperationAdapter.CALLABLE, mapOf("entryPoint" to "hashCode()I"), "Failed requirement.", 1, checkInherited = true),
    DIGEST_MISMATCH(
        OperationAdapter.CALLABLE,
        mapOf("entryPoint" to "call()I"),
        "Reviewed implementation/resource generation does not match actual acquisitions",
        0,
        mismatch = DirectBindingMismatch.DIGEST,
    ),
    GENERATION_MISMATCH(
        OperationAdapter.CALLABLE,
        mapOf("entryPoint" to "call()I"),
        "Reviewed implementation/resource generation does not match actual acquisitions",
        0,
        mismatch = DirectBindingMismatch.GENERATION,
    ),
    MISSING(OperationAdapter.CALLABLE, mapOf("entryPoint" to "missing()I"), "Required value was null.", 1, checkMissing = true),
    ABI2_STRICT(OperationAdapter.CALLABLE, mapOf("entryPoint" to "call()I"), "Read-only/read-write recipes require Landlock ABI 3+ for truncate coverage", 0, abi2 = true, strictJar = true),
    ABI2_WRITE(OperationAdapter.CALLABLE, mapOf("entryPoint" to "call()I"), "Read-only/read-write recipes require Landlock ABI 3+ for truncate coverage", 0, abi2 = true, writeGrant = true),
}

internal enum class ClaimedManagerMode(
    val direct: Boolean = false,
    val unknown: Boolean = false,
    val pendingSlot: Boolean = false,
) {
    LEGACY_STANDARD,
    DIRECT_STANDARD(direct = true),
    DIRECT_UNKNOWN(direct = true, unknown = true),
    DIRECT_PENDING_SLOT(direct = true, pendingSlot = true),
}

internal enum class LegacyAcquisitionMode(
    val unknown: Boolean = false,
    val confined: Boolean = false,
    val concurrent: Boolean = false,
    val suppressionDisabled: Boolean = false,
) {
    STANDARD,
    UNKNOWN(unknown = true, confined = false, concurrent = false, suppressionDisabled = false),
    CONFINED(unknown = false, confined = true, concurrent = false, suppressionDisabled = false),
    CONCURRENT(unknown = false, confined = false, concurrent = true, suppressionDisabled = false),
    SUPPRESSION_DISABLED(unknown = true, confined = false, concurrent = false, suppressionDisabled = true),
}

internal class DirectBindingEngineState {
    val createCalls = AtomicInteger()
    val closes: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>> =
        Collections.synchronizedList(mutableListOf())
    val closeSuccess: MutableMap<FileDescriptor<*, FdState.Open, FdOwnership.Owned>, Boolean> =
        Collections.synchronizedMap(IdentityHashMap())
}

internal class DirectAddRuleEngineState {
    val addCalls = AtomicInteger()
    val closeCalls = AtomicInteger()
    val sameRuleset = AtomicBoolean()
    val restrictCalls = AtomicInteger()
    val realCloseSuccess = AtomicBoolean()
}

internal class ClaimedManagerCloseState {
    val observed: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>> = mutableListOf()
    val unknownRuleset = AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
    val targetSlot = AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
    val pendingFailure = AtomicReference<DirectPendingException>()
    var beforeRulesetClose: () -> Unit = {}
}

internal class LegacyAcquisitionCloseState {
    val token = AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
    val manager = AtomicReference<Thread>()
    val closes = AtomicInteger()
}

internal fun compileFixtureJar(
    directory: Path,
    className: String,
    jarName: String,
    publicClass: Boolean = true,
): Path {
    val visibility = if (publicClass) "public " else ""
    val source = Files.writeString(
        directory.resolve("$className.java"),
        "package fixture; ${visibility}class $className { public int call() { return 42; } }",
    )
    check(ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", directory.toString(), source.toString()) == 0)
    val jar = directory.resolve(jarName)
    JarOutputStream(Files.newOutputStream(jar)).use {
        it.putNextEntry(JarEntry("fixture/$className.class"))
        it.write(Files.readAllBytes(directory.resolve("fixture/$className.class")))
        it.closeEntry()
    }
    return jar
}

internal fun buildReviewedOperation(
    policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    adapter: OperationAdapter,
    implementationSha256: String,
    resourceGeneration: String,
    identity: Map<String, String>,
): ReviewedOperationArtifact {
    val binding = OperationBinding("operation", adapter, implementationSha256, resourceGeneration, identity)
    val document = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy), emptySet(), emptyMap())
    return ReviewedOperationArtifact.load(
        document.toJson(),
        TrustedPolicyReview("operator", document.sha256(), emptySet()),
        binding,
    )
}

internal fun openReusedReplacement(
    path: Path,
    native: NativeEngine,
    targetFdValue: Int,
    attempts: Int,
    reused: MutableList<PreparedPath>,
): PreparedPath {
    repeat(attempts) {
        if (reused.none { it.descriptor.value == targetFdValue }) {
            reused.add(PreparedPath.open(path, native))
        }
    }
    return checkNotNull(reused.firstOrNull { it.descriptor.value == targetFdValue }) {
        "test requires a real newly owned descriptor to reuse fd=$targetFdValue"
    }
}

internal fun awaitLatchIgnoringInterrupts(
    latch: CountDownLatch,
    timeoutSeconds: Long,
    onInterrupted: () -> Unit = {},
) {
    var done = false
    while (!done) {
        try {
            done = latch.await(timeoutSeconds, TimeUnit.SECONDS)
            check(done) { "latch wait timed out after ${timeoutSeconds}s" }
        } catch (_: InterruptedException) {
            onInterrupted()
        }
    }
}

internal fun newAbi2PlatformProvider(originalProvider: PlatformProvider): PlatformProvider =
    object : PlatformProvider by originalProvider {
        override fun getLandlockAbiVersion(): Int = 2

        override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(2)
    }

internal fun createDirectBindingEngine(original: NativeEngine): Pair<NativeEngine, DirectBindingEngineState> {
    val state = DirectBindingEngineState()
    val engine = object : NativeEngine by original {
        override val raw = object : RawSyscallOperations by original.raw {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR && a1 is NativeArg.MemoryArg && a1.value != ManagedSegment.NULL) {
                    state.createCalls.incrementAndGet()
                    return LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                }
                return original.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        override val fileSystem = object : NativeFileSystem by original.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val result = original.fileSystem.close(fd)
                state.closes.add(fd)
                state.closeSuccess[fd] = result is LinuxNative.SyscallResult.Success
                return result
            }
        }
    }
    return engine to state
}

internal fun createDirectAddRuleEngine(
    original: NativeEngine,
    stored: AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>?>,
    seamFailure: AtomicReference<Throwable?>,
): Pair<NativeEngine, DirectAddRuleEngineState> {
    val state = DirectAddRuleEngineState()
    val engine = object : NativeEngine by original {
        override val raw = object : RawSyscallOperations by original.raw {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
                    state.restrictCalls.incrementAndGet()
                    return LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                }
                if (nr == NativeConstants.LANDLOCK_ADD_RULE_NR) {
                    try {
                        state.addCalls.incrementAndGet()
                        val fd = (a1 as NativeArg.FdArg).fd
                        state.sameRuleset.set(fd === stored.get() && fd.isLiveForIo())
                    } catch (problem: Throwable) {
                        seamFailure.compareAndSet(null, problem)
                    }
                    return LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L)
                }
                return original.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        override val fileSystem = object : NativeFileSystem by original.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val target = fd === stored.get()
                if (target) state.closeCalls.incrementAndGet()
                val result = original.fileSystem.close(fd)
                if (target) state.realCloseSuccess.set(result is LinuxNative.SyscallResult.Success)
                return result
            }
        }
    }
    return engine to state
}

internal fun createClaimedManagerEngine(
    originalNative: NativeEngine,
    mode: ClaimedManagerMode,
): Pair<NativeEngine, ClaimedManagerCloseState> {
    val state = ClaimedManagerCloseState()
    val engine = object : NativeEngine by originalNative {
        override val fileSystem = object : NativeFileSystem by originalNative.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                synchronized(state.observed) { state.observed.add(fd) }
                if (fd === state.unknownRuleset.get()) state.beforeRulesetClose()
                val result = originalNative.fileSystem.close(fd)
                if (mode.pendingSlot && fd === state.targetSlot.get()) {
                    check(result is LinuxNative.SyscallResult.Success)
                    throw checkNotNull(state.pendingFailure.get())
                }
                if (mode.unknown && fd === state.unknownRuleset.get()) {
                    check(result is LinuxNative.SyscallResult.Success)
                    throw IllegalStateException("uncertain direct ruleset close")
                }
                return result
            }
        }
    }
    return engine to state
}

internal fun createLegacyAcquisitionEngine(
    originalNative: NativeEngine,
    unknown: Boolean,
    beforeDispatch: Error,
): Pair<NativeEngine, LegacyAcquisitionCloseState> {
    val state = LegacyAcquisitionCloseState()
    val engine = object : NativeEngine by originalNative {
        override val fileSystem = object : NativeFileSystem by originalNative.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (fd === state.token.get()) {
                    check(Thread.currentThread() === state.manager.get()) { "ruleset close must use original manager" }
                    state.closes.incrementAndGet()
                    if (unknown) {
                        originalNative.fileSystem.close(fd).getOrThrow("actual ruleset close")
                        throw beforeDispatch
                    }
                }
                return originalNative.fileSystem.close(fd)
            }
        }
    }
    return engine to state
}

internal class JacocoCoverageClasses(
    val loader: URLClassLoader,
    val reader: Class<*>,
    val sessionVisitor: Class<*>,
    val dataVisitor: Class<*>,
)

internal fun loadJacocoCoverageClasses(agent: Path): JacocoCoverageClasses {
    val prefix = ZipFile(agent.toFile()).use { archive ->
        archive
            .entries()
            .asSequence()
            .map { it.name }
            .filter { it.startsWith("org/jacoco/agent/rt/internal_") && it.endsWith("/core/data/ExecutionDataReader.class") }
            .single()
            .removeSuffix("/core/data/ExecutionDataReader.class")
            .replace('/', '.')
    }
    val loader = URLClassLoader(arrayOf(agent.toUri().toURL()), null)
    return JacocoCoverageClasses(
        loader = loader,
        reader = loader.loadClass("$prefix.core.data.ExecutionDataReader"),
        sessionVisitor = loader.loadClass("$prefix.core.data.ISessionInfoVisitor"),
        dataVisitor = loader.loadClass("$prefix.core.data.IExecutionDataVisitor"),
    )
}

internal fun verifyDirectBindingPrerequisites(
    spec: DirectBindingRefusalCase,
    selected: Class<*>,
    policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    writable: Path?,
) {
    if (spec.writeGrant) check(policy.allowedFsWritePaths.any { Path.of(it.value) == writable })
    if (spec.checkMissing) check(selected.methods.none { it.name == "missing" && it.parameterCount == 0 })
    if (spec.checkInherited) {
        val method = selected.getMethod("hashCode")
        check(method.returnType == Int::class.javaPrimitiveType && method.declaringClass === Any::class.java)
        check(method.declaringClass.classLoader !== selected.classLoader)
    }
}

internal fun buildDirectBindingReview(
    spec: DirectBindingRefusalCase,
    policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    operation: PreparedOperationResources,
): ReviewedOperationArtifact {
    val digest = if (spec.mismatch == DirectBindingMismatch.DIGEST) {
        if (operation.implementationSha256 == "a".repeat(64)) "b".repeat(64) else "a".repeat(64)
    } else {
        operation.implementationSha256
    }
    val generation = if (spec.mismatch == DirectBindingMismatch.GENERATION) {
        operation.resourceGeneration + "-other"
    } else {
        operation.resourceGeneration
    }
    if (spec.mismatch == DirectBindingMismatch.DIGEST) {
        check(digest != operation.implementationSha256 && generation == operation.resourceGeneration)
    }
    if (spec.mismatch == DirectBindingMismatch.GENERATION) {
        check(digest == operation.implementationSha256 && generation != operation.resourceGeneration)
    }
    return buildReviewedOperation(policy, spec.adapter, digest, generation, spec.identity)
}

internal fun verifyDirectBindingMismatchRetry(
    spec: DirectBindingRefusalCase,
    policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    operation: PreparedOperationResources,
    reviewed: ReviewedOperationArtifact,
    actualRuntime: ManagedRuntime,
    reached: AtomicInteger,
    createCalls: AtomicInteger,
) {
    if (spec.mismatch == null) return
    check(reviewed.binding.implementationSha256 != operation.implementationSha256 || reviewed.binding.resourceGeneration != operation.resourceGeneration)
    val retryReview = buildReviewedOperation(
        policy,
        OperationAdapter.SPRING_METHOD,
        operation.implementationSha256,
        operation.resourceGeneration,
        mapOf("beanName" to "bean", "className" to "fixture.Other", "methodDescriptor" to "call()I"),
    )
    val retryFailure = runCatching { actualRuntime.prepare(retryReview, DomainLimits(1, 1), operation) }.exceptionOrNull()
    check(retryFailure is IllegalArgumentException && retryFailure.message == "Failed requirement.")
    check(reached.get() == 1 && createCalls.get() == 0)
}

internal fun verifyDirectBindingPostRefusal(
    owned: List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    paths: List<Pair<FileDescriptor<*, FdState.Open, FdOwnership.Owned>, Path>>,
    actualOwner: DirectResolutionCapture,
    actualRuntime: ManagedRuntime,
    state: DirectBindingEngineState,
    verifyNoDomains: () -> Unit,
) {
    check(owned.all { it.isLiveForIo() && synchronized(state.closes) { state.closes.none { closed -> closed === it } } })
    check(paths.all { (fd, path) -> Files.isSameFile(Path.of("/proc/self/fd/${fd.value}"), path) })
    verifyNoDomains()
    check(actualRuntime.drain(Duration.ofSeconds(5)) == DrainReport.Complete)
    val retired = actualOwner.retireWithResult() as DirectResolutionCapture.Retirement.Complete
    check(retired.history == null)
    check(owned.all { fd -> !fd.isLiveForIo() && state.closeSuccess[fd] == true && synchronized(state.closes) { state.closes.count { it === fd } == 1 } })
    check(owned.all { fd -> !Files.exists(Path.of("/proc/self/fd/${fd.value}")) })
    check(actualOwner.retireWithResult() == retired)
    check(owned.all { fd -> synchronized(state.closes) { state.closes.count { it === fd } == 1 } })
}

internal fun verifyDirectAddRuleOutcome(
    failure: Throwable?,
    actualRuntime: ManagedRuntime,
    stored: AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>?>,
    seamFailure: AtomicReference<Throwable?>,
    state: DirectAddRuleEngineState,
) {
    checkNotNull(stored.get()) { "Real ruleset creation and typed storage required" }
    check(seamFailure.get() == null) { "Ruleset observation failed: ${seamFailure.get()}" }
    check(state.addCalls.get() == 1 && state.sameRuleset.get()) { "Expected one denied add-rule on original ruleset" }
    check(failure is IllegalStateException && failure.message.orEmpty().contains("errno=${NativeConstants.EACCES}")) { "Expected exact EACCES refusal: $failure" }
    check(state.restrictCalls.get() == 0) { "restrict_self must not be dispatched" }
    check(actualRuntime.drain(Duration.ofSeconds(5)) == DrainReport.Complete)
    check(state.closeCalls.get() == 1 && state.realCloseSuccess.get() && !checkNotNull(stored.get()).isLiveForIo())
    check(actualRuntime.drain(Duration.ofSeconds(5)) == DrainReport.Complete)
    check(state.closeCalls.get() == 1) { "Ruleset close replayed" }
}

internal fun verifyClaimedManagerPendingSlotOutcome(
    jar: Path,
    originalNative: NativeEngine,
    runtime: ManagedRuntime,
    operation: PreparedOperationResources,
    directOwner: DirectResolutionCapture?,
    grants: List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    artifactFd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    original: Error,
    observed: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    verifyInternalState: () -> Unit,
) {
    if (directOwner != null) {
        check(grants.all { !it.isLiveForIo() }) { "independent direct sibling grants must close instead of leaking" }
    } else {
        check(grants.all { it.isLiveForIo() })
    }
    val reused = mutableListOf<PreparedPath>()
    try {
        val replacement = openReusedReplacement(jar, originalNative, artifactFd.value, 128, reused)
        repeat(2) {
            val report = runtime.drain(Duration.ofSeconds(5)) as DrainReport.Incomplete
            check(report.cleanupFailure === original && report.liveWorkers == 0 && report.unfinishedInvocations == 0)
        }
        verifyInternalState()
        replacement.validate()
        if (directOwner != null) {
            check(grants.all { grant -> !grant.isLiveForIo() && synchronized(observed) { observed.count { it === grant } } == 1 })
        } else {
            check(grants.all { it.isLiveForIo() })
        }
        check(synchronized(observed) { observed.count { it === artifactFd } } == 1)
        operation.close()
        directOwner?.retire()
        replacement.validate()
    } finally {
        reused.forEach { it.retire() }
    }
}

internal fun verifyClaimedManagerUnknownOutcome(
    jar: Path,
    originalNative: NativeEngine,
    runtime: ManagedRuntime,
    operation: PreparedOperationResources,
    directOwner: DirectResolutionCapture?,
    owned: List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    ruleset: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    observed: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
) {
    check(owned.all { it.isLiveForIo() })
    val reused = mutableListOf<PreparedPath>()
    try {
        val replacement = openReusedReplacement(jar, originalNative, ruleset.value, 128, reused)
        repeat(2) { check(runtime.drain(Duration.ofSeconds(5)) is DrainReport.Incomplete) }
        check(replacement.descriptor.isLiveForIo() && owned.all { it.isLiveForIo() })
        replacement.validate()
        check(synchronized(observed) { observed.count { it === ruleset } } == 1)
        operation.close()
        directOwner?.retire()
        check(replacement.descriptor.isLiveForIo())
    } finally {
        reused.forEach { it.retire() }
    }
}

internal fun verifyClaimedManagerStandardOutcome(
    runtime: ManagedRuntime,
    operation: PreparedOperationResources,
    owned: List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    ruleset: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
    observed: MutableList<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
) {
    check(owned.all { target -> synchronized(observed) { observed.none { it === target } } })
    check(runtime.drain(Duration.ofSeconds(5)) is DrainReport.Incomplete)
    val snapshot = synchronized(observed) { observed.toList() }
    val ruleIndex = snapshot.indexOfFirst { it === ruleset }
    check(ruleIndex >= 0 && snapshot.count { it === ruleset } == 1)
    check(owned.all { target -> snapshot.count { it === target } == 1 && snapshot.indexOfFirst { it === target } > ruleIndex })
    operation.close()
    runtime.drain(Duration.ofSeconds(5))
    check(synchronized(observed) { observed.size } == snapshot.size)
}

internal fun runConcurrentLegacyDrain(
    runtime: ManagedRuntime,
    enteredSweep: CountDownLatch,
    releaseSweep: CountDownLatch,
    beforeCount: () -> Int,
    closeCount: () -> Int,
    verifyForgedAwait: () -> Unit,
): DrainReport {
    val pool = Executors.newFixedThreadPool(2)
    try {
        val first = pool.submit<DrainReport> { runtime.drain(Duration.ofSeconds(5)) }
        check(enteredSweep.await(5, TimeUnit.SECONDS))
        val secondStarted = CountDownLatch(1)
        val second = pool.submit<DrainReport> {
            secondStarted.countDown()
            runtime.drain(Duration.ofSeconds(5))
        }
        check(secondStarted.await(5, TimeUnit.SECONDS))
        verifyForgedAwait()
        check(beforeCount() == 2 && closeCount() == 0)
        releaseSweep.countDown()
        val firstResult = first.get(5, TimeUnit.SECONDS)
        check(second.get(5, TimeUnit.SECONDS) is DrainReport.Incomplete)
        return firstResult
    } finally {
        releaseSweep.countDown()
        pool.shutdown()
        check(pool.awaitTermination(5, TimeUnit.SECONDS))
    }
}

internal fun verifyLegacyAcquisitionPostDrain(
    mode: LegacyAcquisitionMode,
    runtime: ManagedRuntime,
    original: Error,
    beforeDispatch: Error,
    result: DrainReport,
    token: AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    manager: AtomicReference<Thread>,
    closes: AtomicInteger,
    beforeCount: Int,
    pins: PreparedResourceSet,
    readRawCleanupFailure: () -> Any?,
    readRetiredFlag: () -> Boolean,
) {
    check(result is DrainReport.Incomplete && result.cleanupFailure === original) { "drain must preserve original fatal history" }
    if (mode.suppressionDisabled) {
        check(readRawCleanupFailure() === beforeDispatch) { "actual distinct close Error must remain on the original carrier" }
        check(original.suppressed.none { it === beforeDispatch }) { "suppression-disabled original must not invent attachment" }
    }
    check(result.liveWorkers == 0 && result.unfinishedInvocations == 0) { "physical retirement must not retain fabricated live counts: $result" }
    check(readRetiredFlag() == !mode.unknown) { "only authoritative completion may mark the retained owner retired" }
    check(closes.get() == 1) { "exactly one ruleset close must ever dispatch" }
    if (!mode.unknown) check(beforeCount == 2 && !checkNotNull(token.get()).isLiveForIo()) { "explicit drain must perform exactly the first close" }
    check(!checkNotNull(manager.get()).isAlive) { "original manager must physically terminate after settlement" }
    check(runtime.drain(Duration.ofSeconds(5)) is DrainReport.Incomplete && closes.get() == 1)
    if (mode.unknown) check(pins.grants.all { it.path.descriptor.isLiveForIo() }) { "unknown ruleset close must retain every original pin" }
}

internal fun createPreReturnRaceEngine(
    original: NativeEngine,
    token: AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    manager: AtomicReference<Thread>,
    closes: AtomicInteger,
): NativeEngine =
    object : NativeEngine by original {
        override val fileSystem = object : NativeFileSystem by original.fileSystem {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (fd === token.get()) {
                    check(Thread.currentThread() === manager.get())
                    closes.incrementAndGet()
                }
                return original.fileSystem.close(fd)
            }
        }
    }

internal fun createPreReturnEngine(
    original: NativeEngine,
    retainedFd: AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    attempts: AtomicInteger,
    opens: AtomicInteger,
    manager: AtomicReference<Thread>,
    closeThenError: Boolean,
    preDispatch: Boolean,
    verifyForgedSlots: () -> Unit,
): NativeEngine =
    object : NativeEngine by original {
        override val fileSystem = object : NativeFileSystem by original.fileSystem {
            override fun open(
                path: ManagedSegment,
                flags: OpenFlags,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (opens.incrementAndGet() == 2) return LinuxNative.SyscallResult.Error(5, -1)
                verifyForgedSlots()
                manager.set(Thread.currentThread())
                return original.fileSystem.open(path, flags)
            }

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (retainedFd.get() == null) retainedFd.set(fd)
                if (fd === retainedFd.get()) {
                    check(Thread.currentThread() === manager.get())
                    if (attempts.incrementAndGet() == 1 && !preDispatch) {
                        if (closeThenError) {
                            original.fileSystem.close(fd)
                            return LinuxNative.SyscallResult.Error(5, -1)
                        }
                        throw IllegalStateException("before real close")
                    }
                }
                return original.fileSystem.close(fd)
            }
        }
    }

internal fun verifyPreReturnOutcome(
    first: Path,
    second: Path,
    original: NativeEngine,
    runtime: ManagedRuntime,
    foreign: ManagedRuntime,
    fd: AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    attempts: AtomicInteger,
    closeThenError: Boolean,
    preDispatch: Boolean,
) {
    val policy = WorkerPolicyBuilder
        .denyList(RuntimeProfile.HOTSPOT_JIT)
        .allowFsRead(first)
        .allowFsRead(second)
        .build()
    val reused = mutableListOf<PreparedPath>()
    try {
        check(runCatching { runtime.prepare(policy, DomainLimits(1, 1)) }.isFailure)
        val retained = checkNotNull(fd.get())
        if (preDispatch) check(attempts.get() == 0) { "pre-dispatch failure must not close the token" }
        if (!closeThenError) check(retained.isLiveForIo())
        check(runtime.drain(Duration.ofSeconds(5)) is DrainReport.Incomplete) { "cleanup history must remain retained" }
        check(attempts.get() == 1) { "original manager must close exactly once" }
        if (preDispatch) {
            check(!retained.isLiveForIo())
        } else if (!closeThenError) {
            check(retained.isLiveForIo())
        }
        if (closeThenError) {
            val replacement = openReusedReplacement(first, original, retained.value, 64, reused)
            runtime.drain(Duration.ofSeconds(5))
            check(attempts.get() == 1 && replacement.descriptor.isLiveForIo()) { "reused descriptor must remain open" }
        }
    } finally {
        runtime.drain(Duration.ofSeconds(5))
        val retained = fd.get()
        reused.forEach { it.retire() }
        if (!closeThenError && retained != null && retained.isLiveForIo()) {
            original.fileSystem.close(retained)
            retained.markClosed()
        }
        foreign.drain(Duration.ofSeconds(5))
        LinuxNative.setEngine(original)
    }
}

internal fun runPreReturnRaceHarness(
    path: Path,
    original: NativeEngine,
    runtime: ManagedRuntime,
    entered: CountDownLatch,
    release: CountDownLatch,
    closes: AtomicInteger,
    token: AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    manager: AtomicReference<Thread>,
    failure: Throwable,
) {
    val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(path).build()
    val caller = Thread.ofPlatform().start { runCatching { runtime.prepare(policy, DomainLimits(1, 1)) } }
    try {
        check(entered.await(5, TimeUnit.SECONDS))
        caller.interrupt()
        caller.join(5000)
        check(!caller.isAlive)
        val pending = runtime.drain(Duration.ZERO)
        check(pending is DrainReport.Incomplete && pending.liveWorkers == 1)
        check(closes.get() == 0 && checkNotNull(token.get()).isLiveForIo())
        release.countDown()
        val settled = runtime.drain(Duration.ofSeconds(5))
        check(settled is DrainReport.Incomplete && settled.cleanupFailure === failure && settled.liveWorkers == 0) { "settled=$settled failure=$failure closes=${closes.get()}" }
        check(closes.get() == 1 && !checkNotNull(token.get()).isLiveForIo() && !checkNotNull(manager.get()).isAlive)
    } finally {
        release.countDown()
        if (caller.isAlive) caller.interrupt()
        caller.join(5000)
        runtime.drain(Duration.ofSeconds(5))
        LinuxNative.setEngine(original)
    }
}

internal fun runGenerationRaceHarness(
    runtime: ManagedRuntime,
    arrived: CountDownLatch,
    release: CountDownLatch,
    recordedGeneration: () -> Long,
    nextGeneration: () -> Long,
) {
    val caller = Executors.newSingleThreadExecutor()
    try {
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build()
        val result = caller.submit<Throwable?> { runCatching { runtime.prepare(policy, DomainLimits(1, 1)) }.exceptionOrNull() }
        check(arrived.await(5, TimeUnit.SECONDS))
        check(recordedGeneration() == 1L && nextGeneration() == 1L)
        check(runtime.drain(Duration.ZERO) is DrainReport.Incomplete)
        release.countDown()
        check(result.get(5, TimeUnit.SECONDS) is RejectedExecutionException)
        check(nextGeneration() == 1L) { "rejected commit must retain consumed ticket" }
        check(runtime.drain(Duration.ofSeconds(5)) == DrainReport.Complete)
    } finally {
        release.countDown()
        caller.shutdown()
        check(caller.awaitTermination(5, TimeUnit.SECONDS))
        runtime.drain(Duration.ofSeconds(5))
    }
}

internal fun runLegacyInterruptHarness(
    path: Path,
    runtime: ManagedRuntime,
    arrived: CountDownLatch,
    release: CountDownLatch,
    interruptObserved: CountDownLatch,
    manager: AtomicReference<Thread>,
    managerInterrupted: AtomicBoolean,
    rollback: AtomicInteger,
    failure: Throwable,
) {
    val result = AtomicReference<Throwable?>()
    val callerInterrupted = AtomicBoolean()
    val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(path).build()
    val caller = Thread.ofPlatform().start {
        result.set(runCatching { runtime.prepare(policy, DomainLimits(1, 1)) }.exceptionOrNull())
        callerInterrupted.set(Thread.currentThread().isInterrupted)
    }
    try {
        check(arrived.await(5, TimeUnit.SECONDS))
        caller.interrupt()
        caller.join(5000)
        check(!caller.isAlive && result.get() is InterruptedException && callerInterrupted.get())
        val pending = runtime.drain(Duration.ZERO)
        check(pending is DrainReport.Incomplete && pending.liveWorkers == 1 && checkNotNull(manager.get()).isAlive)
        check(interruptObserved.await(5, TimeUnit.SECONDS))
        release.countDown()
        val settled = runtime.drain(Duration.ofSeconds(5))
        check(settled is DrainReport.Incomplete && settled.cleanupFailure === failure && settled.liveWorkers == 0)
        checkNotNull(manager.get()).join(5000)
        check(managerInterrupted.get() && rollback.get() == 2 && !checkNotNull(manager.get()).isAlive)
    } finally {
        release.countDown()
        if (caller.isAlive) caller.interrupt()
        caller.join(5000)
        runtime.drain(Duration.ofSeconds(5))
    }
}

internal fun runLegacyCancelHarness(
    path: Path,
    native: RuntimeSnapshot,
    runtime: ManagedRuntime,
    arrived: CountDownLatch,
    release: CountDownLatch,
    interruptObserved: CountDownLatch,
    interrupted: AtomicBoolean,
    stores: AtomicInteger,
    rollback: AtomicInteger,
    managerThread: AtomicReference<Thread>,
    failure: Throwable,
    inspectAndOfferDuplicate: (() -> Unit) -> Unit,
) {
    val callers = Executors.newFixedThreadPool(2)
    try {
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(path).build()
        val first = callers.submit<Throwable?> { runCatching { runtime.prepare(policy, DomainLimits(1, 1)) }.exceptionOrNull() }
        check(arrived.await(5, TimeUnit.SECONDS))
        val second = callers.submit<Throwable?> { runCatching { runtime.prepare(policy, DomainLimits(1, 1)) }.exceptionOrNull() }
        inspectAndOfferDuplicate {
            check(first.get(5, TimeUnit.SECONDS) is TimeoutException)
            check(second.get(5, TimeUnit.SECONDS) is TimeoutException)
            check(interruptObserved.await(5, TimeUnit.SECONDS))
            check(interrupted.get()) { "original running manager must observe cancellation interrupt" }
            check(runtime.drain(Duration.ofMillis(50)) is DrainReport.Incomplete)
            check(checkNotNull(managerThread.get()).isAlive && stores.get() == 1 && rollback.get() == 0)
            release.countDown()
        }
        val report = runtime.drain(Duration.ofSeconds(5))
        check(report is DrainReport.Incomplete && report.cleanupFailure === failure)
        check(rollback.get() == 2 && stores.get() == 1) { "queued canceled callable must not reacquire" }
        checkNotNull(managerThread.get()).join(5000)
        check(!checkNotNull(managerThread.get()).isAlive)
    } finally {
        release.countDown()
        callers.shutdown()
        check(callers.awaitTermination(5, TimeUnit.SECONDS))
        runtime.drain(Duration.ofSeconds(5))
    }
    check(native.engineIdentity === LinuxNative.snapshot().engineIdentity)
}

internal fun readOwnedCoverageBytes(file: Path): ByteArray {
    check(Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) { "Missing owned child coverage" }
    val size = Files.size(file)
    check(size in 1L..8_388_608L) { "Invalid owned child coverage size" }
    val bytes = Files.readAllBytes(file)
    check(bytes.size.toLong() == size) { "Owned child coverage changed while reading" }
    return bytes
}

internal fun capturePendingSlotFailureWithHook(
    policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    selected: Class<*>,
    swapAfterValidationPermit: (DirectResolutionCapture, () -> Unit) -> () -> Unit,
): DirectPendingException {
    val pendingOwner = DirectResolutionCapture.create()
    try {
        val pendingOperation = pendingOwner.prepare(RuntimeProfile.HOTSPOT_JIT, policy, selected, emptySet())
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val validationFailure = AtomicReference<Throwable?>()
        val previous = swapAfterValidationPermit(
            pendingOwner,
            {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            },
        )
        val validator = Thread.ofPlatform().start {
            runCatching { pendingOperation.validate() }.exceptionOrNull()?.let { validationFailure.set(it) }
        }
        try {
            check(entered.await(5, TimeUnit.SECONDS))
            return runCatching { pendingOperation.close() }.exceptionOrNull() as DirectPendingException
        } finally {
            release.countDown()
            validator.join(5000)
            swapAfterValidationPermit(pendingOwner, previous)
            check(!validator.isAlive && validationFailure.get() == null)
        }
    } finally {
        pendingOwner.retire()
    }
}

internal fun withConfinedHelperConfiguration(
    directory: Path,
    policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
    invoke: (ConfinedHelperConfiguration, FrozenStackScoping.Legacy) -> Unit,
) {
    val child = ProcessBuilder("/bin/true").start()
    try {
        check(child.waitFor(5, TimeUnit.SECONDS))
        val context = SupervisorContext("", directory, child, Thread())
        val configuration = ConfinedHelperConfiguration(
            CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy),
            context,
            emptyList(),
            HelperSupportLifetime.NoWriters,
            HelperSecurityObservation(),
        )
        val legacy = FrozenStackScoping.Legacy(io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy)
        invoke(configuration, legacy)
    } finally {
        if (child.isAlive) child.destroyForcibly()
        check(child.waitFor(5, TimeUnit.SECONDS))
    }
}

internal fun closeDirectTeardown(
    runtime: ManagedRuntime?,
    owner: DirectResolutionCapture?,
    original: RuntimeSnapshot,
    restoreProvider: (() -> Unit)? = null,
) {
    try {
        runtime?.drain(Duration.ofSeconds(5))
    } finally {
        try {
            owner?.retire()
        } finally {
            try {
                restoreProvider?.invoke()
            } finally {
                LinuxNative.setEngine(original.engineIdentity as NativeEngine)
            }
        }
    }
}
