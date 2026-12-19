package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PlatformProvider
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.internal.execution.ConfinedHelperConfiguration
import io.mazewall.enforcer.internal.execution.DirectClaimAction
import io.mazewall.enforcer.internal.execution.DirectResolutionCapture
import io.mazewall.enforcer.internal.execution.DomainDrainSnapshot
import io.mazewall.enforcer.internal.execution.FrozenStackScoping
import io.mazewall.enforcer.internal.execution.LegacyAcquisition
import io.mazewall.enforcer.internal.execution.LegacyDrainPermit
import io.mazewall.enforcer.internal.execution.LegacyOwnershipKey
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.landlock.LandlockRuleset
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.landlock.RulesetState
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.UsesProcessDescriptors
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import org.junit.jupiter.api.util.ReadsSystemProperty
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.system.exitProcess

@Execution(ExecutionMode.CONCURRENT)
@ReadsSystemProperty
@UsesProcessDescriptors
class PreparedCloseOwnershipTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `failed acquisition retains its original manager and ruleset until explicit drain`() = runProbe("legacy338")

    @Test
    fun `suppression disabled startup fatal retains distinct owned ruleset close fatal`() = runProbe("legacy338suppression")

    @Test
    fun `dispatched uncertain ruleset close is never replayed after descriptor reuse`() = runProbe("legacy338unknown")

    @Test
    fun `confined Legacy acquisition retains its ruleset through manager drain`() = runProbe("legacy338confined")

    @Test
    fun `owned acquisition rejects wrong resource policy and engine before effects`() = runProbe("legacy338provenance")

    @Test
    fun `claimed origin accepts separate snapshots of the original engine and retires aggregate once`() = runProbe("legacy338claimed")

    @Test
    fun `concurrent drains share the original manager cleanup pass`() = runProbe("legacy338concurrent")

    @Test
    fun `cancelled running and queued preparations retain manager until their real boundaries exit`() = runProbe("legacy338cancel")

    @Test
    fun `interrupted caller preserves its flag while actual manager retains acquisition`() = runProbe("legacy338interrupt")

    @Test
    fun `failed actual domain construction consumes its reserved generation`() = runProbe("legacy338generation")

    @Test
    fun `drain after actual generation reservation prevents domain commit without reusing the ticket`() = runProbe("legacy338generationrace")

    @Test
    fun `predispatch close retains owner while dispatched close is terminal`() = runProbe("path")

    @Test
    fun `helper plan retries retained support without closing borrowed roots`() = runProbe("plan")

    @Test
    fun `claimed manager rollback retires exact artifact and grants once after ruleset`() = runProbe("legacy338claimedmanager")

    @Test
    fun `direct manager rejects process-only adapter before owner transfer`() = runProbe("direct-binding-koog")

    @Test
    fun `direct manager rejects mismatched spring class before owner transfer`() = runProbe("direct-binding-spring")

    @Test
    fun `direct manager rejects inherited bootstrap method before owner transfer`() = runProbe("direct-binding-inherited")

    @Test
    fun `direct manager rejects wrong implementation digest without consuming owner`() = runProbe("direct-binding-digest")

    @Test
    fun `direct manager rejects wrong resource generation without consuming owner`() = runProbe("direct-binding-generation")

    @Test
    fun `direct manager rejects missing callable before owner transfer`() = runProbe("direct-binding-missing")

    @Test
    fun `direct manager rejects strict recipe under captured abi two before owner transfer`() = runProbe("direct-binding-abi2")

    @Test
    fun `direct manager rejects write grant under captured abi two before owner transfer`() = runProbe("direct-binding-abi2-write")

    @Test
    fun `direct add rule denial retains the real ruleset for original manager rollback`() = runProbe("direct338-addrule")

    @Test
    fun `direct result manager rollback retires original artifact after ruleset`() = runProbe("direct338claimedmanager")

    @Test
    fun `direct unknown ruleset close retains pins and never closes reused descriptor`() = runProbe("direct338unknown")

    @Test
    fun `direct dispatched slot close throwing pending remains unknown and never replays`() = runProbe("direct338pendingslot")

    @Test
    fun `operation resources retry a retained grant after closing artifact`() = runProbe("operation")

    @Test
    fun `operation resources retain an unknown close without replay`() = runProbe("operation-unknown")

    @Test
    fun `landlock owner retries retained ruleset and closes independent grants`() = runProbe("landlock")

    @Test
    fun `manager retains pre-return path cleanup after second open fails`() = runProbe("legacy338prereturn")

    @Test
    fun `uncertain pre-return close is not replayed after descriptor reuse`() = runProbe("legacy338prereturn-reuse")

    @Test
    fun `stored pre-return owner survives caller cancellation until manager exits`() = runProbe("legacy338prereturn-race")

    @Test
    fun `pre-return path close pre-dispatch failure retries on original manager`() = runProbe("legacy338prereturn-predispatch")

    private fun runProbe(mode: String) {
        if (mode in isolatedModes) {
            runIsolatedProbe(directory, mode)
        } else {
            pool.run(directory, mode)
        }
    }

    companion object {
        private val isolatedModes = setOf("legacy338suppression")

        private val pool = ChildProbePool(PreparedCloseOwnershipProbe::class.java.name, "ownership", timeoutSeconds = 20L)

        private var coverageClasses: JacocoCoverageClasses? = null
        private val validatorLock = Any()

        private fun ensureCoverageClasses(agent: Path): JacocoCoverageClasses =
            synchronized(validatorLock) {
                coverageClasses ?: loadJacocoCoverageClasses(agent).also { coverageClasses = it }
            }

        private fun runIsolatedProbe(
            directory: Path,
            mode: String,
        ) {
            val coverageFile = ChildProbePool.runIsolated(PreparedCloseOwnershipProbe::class.java.name, "ownership", directory, mode, "close-ownership-$mode.log", timeoutSeconds = 20L)
            if (coverageFile != null) validateOwnedCoverage(coverageFile, Path.of(requireNotNull(System.getProperty("mazewall.test.childCoverage.agent"))))
        }

        private fun validateOwnedCoverage(
            file: Path,
            agent: Path,
        ) {
            val bytes = readOwnedCoverageBytes(file)
            val coverage = ensureCoverageClasses(agent)
            val loader = coverage.loader
            val readerType = coverage.reader
            val sessionVisitor = coverage.sessionVisitor
            val dataVisitor = coverage.dataVisitor
            var sessions = 0
            var records = 0
            var ownershipHit = false
            val sessionProxy = java.lang.reflect.Proxy.newProxyInstance(loader, arrayOf(sessionVisitor)) { _, _, _ ->
                sessions++
                null
            }
            val dataProxy = java.lang.reflect.Proxy.newProxyInstance(loader, arrayOf(dataVisitor)) { _, _, args ->
                val entry = checkNotNull(args).single()
                records++
                val name = entry.javaClass.getMethod("getName").invoke(entry) as String
                val hits = entry.javaClass.getMethod("hasHits").invoke(entry) as Boolean
                if ((name.startsWith("io/mazewall/enforcer/api/execution/") || name.startsWith("io/mazewall/ffi/enforcer/internal/PreparedPath")) && hits) ownershipHit = true
                null
            }
            ByteArrayInputStream(bytes).use { stream ->
                val reader = readerType.getConstructor(InputStream::class.java).newInstance(stream)
                readerType.getMethod("setSessionInfoVisitor", sessionVisitor).invoke(reader, sessionProxy)
                readerType.getMethod("setExecutionDataVisitor", dataVisitor).invoke(reader, dataProxy)
                val read = readerType.getMethod("read")
                while (read.invoke(reader) as Boolean) { /* consume complete blocks */ }
                check(stream.available() == 0 && sessions > 0 && records > 0 && ownershipHit) { "Incomplete owned child coverage" }
            }
        }

        @JvmStatic
        @AfterAll
        fun shutdownPool() {
            val coverageFiles = pool.shutdownAndCollectCoverage()
            val agent = System.getProperty("mazewall.test.childCoverage.agent")?.let(Path::of)
            if (agent != null) {
                coverageFiles.forEach { validateOwnedCoverage(it, agent) }
            }
            coverageClasses?.loader?.close()
            coverageClasses = null
        }
    }
}

internal object PreparedCloseOwnershipProbe {
    private val fiveSeconds: Duration = Duration.ofSeconds(5)
    private val legacyEffectsClass: Class<*> by lazy {
        Class.forName("io.mazewall.enforcer.internal.execution.LegacyAcquisitionEffects")
    }
    private val carrierClass: Class<*> by lazy {
        Class.forName("io.mazewall.enforcer.internal.execution.LegacyAcquisition")
    }

    @JvmStatic
    fun main(args: Array<String>) {
        if (args.firstOrNull() == ChildProbePool.BATCH_ARG) {
            ChildProbePool.serve { directory, mode -> runModeSafely(directory, mode) }
            exitProcess(0)
        }
        runModeSafely(Path.of(args[0]), args[1])
    }

    private fun runModeSafely(
        directory: Path,
        mode: String,
    ) {
        val previousEngine = LinuxNative.engineIdentity as NativeEngine
        try {
            dispatchMode(directory, mode)
        } finally {
            LinuxNative.setEngine(previousEngine)
            Platform.resetToDefault()
        }
    }

    private fun dispatchMode(
        dir: Path,
        mode: String,
    ) {
        val handlers: Map<String, () -> Unit> =
            mapOf(
                "direct-binding-koog" to { directBindingRefusal(dir, DirectBindingRefusalCase.KOOG) },
                "direct-binding-spring" to { directBindingRefusal(dir, DirectBindingRefusalCase.SPRING) },
                "direct-binding-inherited" to { directBindingRefusal(dir, DirectBindingRefusalCase.INHERITED) },
                "direct-binding-digest" to { directBindingRefusal(dir, DirectBindingRefusalCase.DIGEST_MISMATCH) },
                "direct-binding-generation" to { directBindingRefusal(dir, DirectBindingRefusalCase.GENERATION_MISMATCH) },
                "direct-binding-missing" to { directBindingRefusal(dir, DirectBindingRefusalCase.MISSING) },
                "direct-binding-abi2-write" to { directBindingRefusal(dir, DirectBindingRefusalCase.ABI2_WRITE) },
                "direct-binding-abi2" to { directBindingRefusal(dir, DirectBindingRefusalCase.ABI2_STRICT) },
                "direct338-addrule" to { directAddRule338(dir) },
                "legacy338suppression" to { legacyAcquisition338(dir, LegacyAcquisitionMode.SUPPRESSION_DISABLED) },
                "legacy338prereturn-race" to { legacyPreReturnRace338(dir) },
                "legacy338prereturn" to { legacyPreReturn338(dir, closeThenError = false, preDispatch = false) },
                "legacy338prereturn-reuse" to { legacyPreReturn338(dir, closeThenError = true, preDispatch = false) },
                "legacy338prereturn-predispatch" to { legacyPreReturn338(dir, closeThenError = false, preDispatch = true) },
                "legacy338provenance" to { probeLegacyProvenance338(dir) },
                "legacy338claimed" to { probeLegacyClaimed338(dir) },
                "legacy338claimedmanager" to { legacyClaimedManager338(dir, ClaimedManagerMode.LEGACY_STANDARD) },
                "direct338claimedmanager" to { legacyClaimedManager338(dir, ClaimedManagerMode.DIRECT_STANDARD) },
                "direct338unknown" to { legacyClaimedManager338(dir, ClaimedManagerMode.DIRECT_UNKNOWN) },
                "direct338pendingslot" to { legacyClaimedManager338(dir, ClaimedManagerMode.DIRECT_PENDING_SLOT) },
                "legacy338cancel" to { legacyCancel338(dir) },
                "legacy338interrupt" to { legacyInterrupt338(dir) },
                "legacy338generation" to { legacyGeneration338() },
                "legacy338generationrace" to { legacyGenerationRace338() },
                "legacy338unknown" to { legacyAcquisition338(dir, LegacyAcquisitionMode.UNKNOWN) },
                "legacy338confined" to { legacyAcquisition338(dir, LegacyAcquisitionMode.CONFINED) },
                "legacy338concurrent" to { legacyAcquisition338(dir, LegacyAcquisitionMode.CONCURRENT) },
                "legacy338" to { legacyAcquisition338(dir, LegacyAcquisitionMode.STANDARD) },
                "plan" to { probePlan(dir) },
                "operation" to { probeOperation(dir, unknown = false) },
                "operation-unknown" to { probeOperation(dir, unknown = true) },
                "landlock" to {
                    probeLandlock(dir) { resources, ruleset ->
                        PreparedLandlock::class.java
                            .getDeclaredConstructor(PreparedResourceSet::class.java, LandlockRuleset::class.java)
                            .apply { isAccessible = true }
                            .newInstance(resources, ruleset)
                    }
                },
                "path" to { probePath(dir) },
            )
        handlers.getValue(mode).invoke()
    }

    private fun readField(
        target: Any,
        name: String,
    ): Any? =
        target.javaClass
        .getDeclaredField(name)
        .apply { isAccessible = true }
        .get(target)

    private fun readFieldFrom(
        owner: Class<*>,
        target: Any?,
        name: String,
    ): Any? = owner.getDeclaredField(name).apply { isAccessible = true }.get(target)

    private fun writeField(
        target: Any,
        name: String,
        value: Any?,
    ) {
        target.javaClass
            .getDeclaredField(name)
            .apply { isAccessible = true }
            .set(target, value)
    }

    private fun readActiveLegacy(runtime: ManagedRuntime): Any {
        val control = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "legacyControl"))
        return checkNotNull(readField(control, "active"))
    }

    @Suppress("UNCHECKED_CAST")
    private fun readAcquiredRuleset(runtime: ManagedRuntime): FileDescriptor<*, FdState.Open, FdOwnership.Owned> {
        val shell = checkNotNull(readField(readActiveLegacy(runtime), "landlock"))
        return checkNotNull(readFieldFrom(PreparedLandlock::class.java, shell, "acquiredRuleset"))
            as FileDescriptor<*, FdState.Open, FdOwnership.Owned>
    }

    @Suppress("UNCHECKED_CAST")
    private fun readFirstManagedSlotFd(runtime: ManagedRuntime): FileDescriptor<*, FdState.Open, FdOwnership.Owned> {
        val capture = checkNotNull(readField(readActiveLegacy(runtime), "managedCapture"))
        val first = checkNotNull((readField(capture, "slots") as List<*>).first())
        return checkNotNull(readField(first, "descriptor")) as FileDescriptor<*, FdState.Open, FdOwnership.Owned>
    }

    private fun environmentNative(runtime: ManagedRuntime): NativeEngine = (readFieldFrom(ManagedRuntime::class.java, runtime, "environment") as InstallationEnvironment).native

    private fun newLegacyEffects(vararg callbacks: () -> Unit): Any =
        legacyEffectsClass
            .getDeclaredConstructor(*Array<Class<*>>(callbacks.size) { Function0::class.java })
            .apply { isAccessible = true }
            .newInstance(*callbacks)

    private fun newManagedRuntime(
        environment: InstallationEnvironment,
        prepareTimeout: Duration = fiveSeconds,
        drainTimeout: Duration = fiveSeconds,
        effects: Any? = null,
    ): ManagedRuntime =
        if (effects == null) {
            ManagedRuntime::class.java
                .getDeclaredConstructor(RuntimeProfile::class.java, InstallationEnvironment::class.java, Duration::class.java, Duration::class.java)
                .apply { isAccessible = true }
                .newInstance(RuntimeProfile.HOTSPOT_JIT, environment, prepareTimeout, drainTimeout)
        } else {
            ManagedRuntime::class.java
                .getDeclaredConstructor(RuntimeProfile::class.java, InstallationEnvironment::class.java, Duration::class.java, Duration::class.java, legacyEffectsClass)
                .apply { isAccessible = true }
                .newInstance(RuntimeProfile.HOTSPOT_JIT, environment, prepareTimeout, drainTimeout, effects)
        }

    private fun legacyPreReturnRace338(directory: Path) {
        val path = Files.writeString(directory.resolve("race"), "race")
        val original = LinuxNative.snapshot()
        val token = AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        val manager = AtomicReference<Thread>()
        val closes = AtomicInteger()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val failure = AssertionError("after typed path store")
        LinuxNative.setEngine(createPreReturnRaceEngine(original, token, manager, closes))
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        lateinit var runtime: ManagedRuntime
        val noOp: () -> Unit = {}
        runtime = newManagedRuntime(
            environment,
            effects = newLegacyEffects(noOp, noOp, noOp, {
            manager.set(Thread.currentThread())
            token.set(readFirstManagedSlotFd(runtime))
            entered.countDown()
            awaitLatchIgnoringInterrupts(release, 10)
            throw failure
        }),
        )
        runPreReturnRaceHarness(path, original, runtime, entered, release, closes, token, manager, failure)
    }

    private fun verifyForgedPreReturnSlots(
        runtime: ManagedRuntime,
        foreign: ManagedRuntime,
        first: Path,
        opens: AtomicInteger,
        attempts: AtomicInteger,
    ) {
        val control = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "legacyControl"))
        val record = checkNotNull(readField(control, "active")) as LegacyAcquisition
        val capture = checkNotNull(readField(record, "managedCapture")) as PreparedResourceSet.ManagedCapture
        val key = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "legacyOwnershipKey")) as LegacyOwnershipKey
        check(runCatching { PreparedPath.ManagedSlot(foreign, key, record, capture, environmentNative(runtime), first) {}.open() }.exceptionOrNull() is IllegalStateException)
        check(runCatching { PreparedPath.ManagedSlot(runtime, key, record, capture, environmentNative(runtime), first) {}.open() }.exceptionOrNull() is IllegalStateException)
        val definition = readField(checkNotNull(readField(record, "request")), "definition") as PolicyDefinition<*>
        var callbacks = 0
        check(runCatching { PreparedResourceSet.ManagedCapture(runtime, key, record, definition, environmentNative(runtime)) { callbacks++ }.capture() }.exceptionOrNull() is IllegalStateException)
        check(callbacks == 0) { "forged capture must not invoke callback" }
        val activeSlot = (readField(capture, "slots") as List<*>).first() as PreparedPath.ManagedSlot
        check(runCatching { activeSlot.closeOwned() }.exceptionOrNull() is IllegalStateException)
        check(runCatching { activeSlot.open() }.exceptionOrNull() is IllegalStateException)
        check(opens.get() == 1 && attempts.get() == 0) { "forged runtime, slot and phase must fail before effects" }
    }

    private fun legacyPreReturn338(
        directory: Path,
        closeThenError: Boolean,
        preDispatch: Boolean,
    ) {
        val first = Files.writeString(directory.resolve("first"), "first")
        val second = Files.writeString(directory.resolve("second"), "second")
        val original = LinuxNative.snapshot()
        val fd = AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        val attempts = AtomicInteger()
        val opens = AtomicInteger()
        val manager = AtomicReference<Thread>()
        lateinit var runtime: ManagedRuntime
        lateinit var foreign: ManagedRuntime
        LinuxNative.setEngine(
            createPreReturnEngine(original, fd, attempts, opens, manager, closeThenError, preDispatch) {
            verifyForgedPreReturnSlots(runtime, foreign, first, opens, attempts)
        },
        )
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        runtime = if (preDispatch) {
            val calls = AtomicInteger()
            newManagedRuntime(
                environment,
                effects = newLegacyEffects({}, {
                if (calls.incrementAndGet() == 1) {
                    fd.set(readFirstManagedSlotFd(runtime))
                    throw IllegalStateException("before path close dispatch")
                }
            }),
            )
        } else {
            newManagedRuntime(environment)
        }
        foreign = newManagedRuntime(environment)
        verifyPreReturnOutcome(first, second, original, runtime, foreign, fd, attempts, closeThenError, preDispatch)
    }

    private fun readNextGeneration(runtime: ManagedRuntime): Long {
        val state = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "shared"))
        return checkNotNull(readField(state, "nextGeneration")) as Long
    }

    private fun legacyGenerationRace338() {
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val arrived = CountDownLatch(1)
        val release = CountDownLatch(1)
        val recorded = AtomicLong()
        lateinit var runtime: ManagedRuntime
        val effects = newLegacyEffects({}, {}, {
            recorded.set(readField(readActiveLegacy(runtime), "reservedGeneration") as Long)
            arrived.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        })
        runtime = newManagedRuntime(environment, effects = effects)
        runGenerationRaceHarness(runtime, arrived, release, { recorded.get() }, { readNextGeneration(runtime) })
    }

    private fun legacyGeneration338() {
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val runtime = newManagedRuntime(environment)
        try {
            val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build()
            val failure = runCatching { runtime.prepare(policy, DomainLimits(1, Int.MAX_VALUE)) }.exceptionOrNull()
            check(failure is OutOfMemoryError) { "oversized ArrayBlockingQueue must actually fail: $failure" }
            check(readNextGeneration(runtime) == 1L) { "failed actual domain construction must consume generation one" }
            check(runtime.prepare(policy, DomainLimits(1, 1)).generation == 2L) { "the next domain must not reuse the consumed generation" }
        } finally {
            runtime.drain(fiveSeconds)
        }
    }

    private fun legacyInterrupt338(directory: Path) {
        val path = Files.writeString(directory.resolve("interrupted"), "resource")
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val arrived = CountDownLatch(1)
        val release = CountDownLatch(1)
        val manager = AtomicReference<Thread>()
        val managerInterrupted = AtomicBoolean()
        val failure = AssertionError("interrupted acquisition")
        val rollback = AtomicInteger()
        val effects = newLegacyEffects(
            {
                manager.set(Thread.currentThread())
                arrived.countDown()
                awaitLatchIgnoringInterrupts(release, 5) { managerInterrupted.set(true) }
                throw failure
            },
            { if (rollback.incrementAndGet() == 1) throw AssertionError("predispatch") },
        )
        val runtime = newManagedRuntime(environment, effects = effects)
        runLegacyInterruptHarness(path, runtime, arrived, release, manager, managerInterrupted, rollback, failure)
    }

    private fun verifyQueuedCancellationTask(
        runtime: ManagedRuntime,
        executor: ThreadPoolExecutor,
        stores: AtomicInteger,
    ): Pair<Runnable, Pair<Any, Any>> {
        val control = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "legacyControl"))
        val gate = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "lock"))
        val physical = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "managerThread"))
        val shared = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "shared"))
        val preparations = shared.javaClass.getDeclaredField("preparations").apply { isAccessible = true }
        val queued = checkNotNull(executor.queue.poll(5, TimeUnit.SECONDS)) { "real second preparation must reach the original manager queue" }
        try {
            check(queued.javaClass.name.endsWith("LegacyPreparationTask"))
            queued.javaClass.declaredFields.forEach { field ->
                val ordinary = runCatching { field.get(queued) }.getOrNull()
                check(ordinary !== control && ordinary !== gate && ordinary !== physical) { "ordinary same-package field access exposed a private job capability" }
            }
            val before = preparations.getInt(shared)
            check(runCatching { queued.run() }.exceptionOrNull() is IllegalStateException) { "foreign run must refuse before Callable or bookkeeping" }
            check(preparations.getInt(shared) == before && stores.get() == 1)
        } finally {
            check(executor.queue.offer(queued, 5, TimeUnit.SECONDS)) { "restore the exact queued job" }
        }
        return queued to (shared to preparations)
    }

    private fun legacyCancel338(directory: Path) {
        val path = Files.writeString(directory.resolve("cancel"), "resource")
        val native = LinuxNative.snapshot()
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val arrived = CountDownLatch(1)
        val release = CountDownLatch(1)
        val interrupted = AtomicBoolean()
        val stores = AtomicInteger()
        val rollback = AtomicInteger()
        val managerThread = AtomicReference<Thread>()
        val failure = AssertionError("held after ruleset store")
        val effects = newLegacyEffects(
            {
                stores.incrementAndGet()
                managerThread.set(Thread.currentThread())
                arrived.countDown()
                awaitLatchIgnoringInterrupts(release, 5) { interrupted.set(true) }
                throw failure
            },
            { if (rollback.incrementAndGet() == 1) throw AssertionError("predispatch") },
        )
        val runtime = newManagedRuntime(environment, prepareTimeout = Duration.ofMillis(300), effects = effects)
        runLegacyCancelHarness(path, native, runtime, arrived, release, interrupted, stores, rollback, managerThread, failure) { waitCallersAndRelease ->
            val executor = readFieldFrom(ManagedRuntime::class.java, runtime, "manager") as ThreadPoolExecutor
            val (queued, sharedPair) = verifyQueuedCancellationTask(runtime, executor, stores)
            val shared = sharedPair.first
            val preparations = sharedPair.second as java.lang.reflect.Field
            waitCallersAndRelease()
            val duplicateDone = CountDownLatch(1)
            val duplicateFailure = AtomicReference<Throwable?>()
            check(
                executor.queue.offer({
                try {
                    val before = preparations.getInt(shared)
                    queued.run()
                    check(preparations.getInt(shared) == before) { "duplicate run must not decrement a second time" }
                } catch (problem: Throwable) {
                    duplicateFailure.set(problem)
                } finally {
                    duplicateDone.countDown()
                }
            }, 5, TimeUnit.SECONDS),
            )
            check(duplicateDone.await(5, TimeUnit.SECONDS) && duplicateFailure.get() == null)
        }
    }

    private fun directBindingRefusal(
        directory: Path,
        spec: DirectBindingRefusalCase,
    ) {
        val jar = compileFixtureJar(directory, "BindingOwner", "binding-owner.jar")
        val original = LinuxNative.snapshot()
        check(original.engineIdentity === io.mazewall.ffi.internal.RealNativeEngine)
        val originalProvider = readFieldFrom(Platform::class.java, null, "provider") as PlatformProvider
        val (engine, state) = createDirectBindingEngine(original)
        var owner: DirectResolutionCapture? = null
        var runtime: ManagedRuntime? = null
        LinuxNative.setEngine(engine)
        try {
            if (spec.abi2) Platform.setProvider(newAbi2PlatformProvider(originalProvider))
            runDirectBindingInLoader(directory, jar, spec, engine, state, { owner = it }, { runtime = it })
        } finally {
            closeDirectTeardown(runtime, owner, original) { Platform.setProvider(originalProvider) }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun runDirectBindingInLoader(
        directory: Path,
        jar: Path,
        spec: DirectBindingRefusalCase,
        engine: NativeEngine,
        state: DirectBindingEngineState,
        onOwner: (DirectResolutionCapture) -> Unit,
        onRuntime: (ManagedRuntime) -> Unit,
    ) {
        URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
            val writable = if (spec.writeGrant) Files.createDirectory(directory.resolve("writable")) else null
            val builder = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar)
            if (writable != null) builder.allowFsReadWrite(writable)
            val policy = builder.build()
            val selected = loader.loadClass("fixture.BindingOwner")
            verifyDirectBindingPrerequisites(spec, selected, policy, writable)
            val actualOwner = DirectResolutionCapture.create().also(onOwner)
            val operation = actualOwner.prepare(RuntimeProfile.HOTSPOT_JIT, policy, selected, if (spec.strictJar) setOf(jar) else emptySet())
            val captured = checkNotNull(actualOwner.capturedForTest())
            val artifact = checkNotNull(captured.root)
            val resources = captured.resources
            val strictPaths = readFieldFrom(PreparedResourceSet::class.java, resources, "strict") as List<PreparedPath>
            check(strictPaths.size == if (spec.strictJar) 1 else 0)
            if (spec.writeGrant) check(resources.grants.any { it.write && Files.isSameFile(it.path.resolved, requireNotNull(writable)) })
            val paths = resources.grants.map { it.path.descriptor to it.path.resolved } + strictPaths.map { it.descriptor to it.resolved } + (artifact.descriptor to artifact.resolved)
            val owned = paths.map { it.first }
            val reached = AtomicInteger()
            writeField(actualOwner, "afterValidationPermit", {
                reached.incrementAndGet()
                Unit
            })
            val reviewed = buildDirectBindingReview(spec, policy, operation)
            val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
            if (spec.abi2) check(environment.native.engineIdentity === engine && environment.platform.capabilities.matrix.landlockAbiVersion == 2)
            val actualRuntime = newManagedRuntime(environment).also(onRuntime)
            val failure = runCatching { actualRuntime.prepare(reviewed, DomainLimits(1, 1), operation) }.exceptionOrNull()
            check(failure is IllegalArgumentException && failure.message == spec.expectedMessage) { "Unexpected binding refusal: $failure" }
            check(reached.get() == spec.expectedValidationPermits)
            check(state.createCalls.get() == 0)
            verifyDirectBindingMismatchRetry(spec, policy, operation, reviewed, actualRuntime, reached, state.createCalls)
            verifyDirectBindingPostRefusal(owned, paths, actualOwner, actualRuntime, state) {
                val domains = (readFieldFrom(ManagedRuntime::class.java, actualRuntime, "shared") as ManagedRuntime.RuntimeState).domains
                check(domains.isEmpty()) { "No worker domain may be created" }
            }
        }
    }

    private fun directAddRule338(directory: Path) {
        val jar = compileFixtureJar(directory, "AddRuleOwner", "add-rule-owner.jar")
        val original = LinuxNative.snapshot()
        check(original.engineIdentity === io.mazewall.ffi.internal.RealNativeEngine) { "Real native engine required" }
        val stored = AtomicReference<FileDescriptor<*, FdState.Open, FdOwnership.Owned>?>()
        val seamFailure = AtomicReference<Throwable?>()
        val (engine, state) = createDirectAddRuleEngine(original, stored, seamFailure)
        var owner: DirectResolutionCapture? = null
        var runtime: ManagedRuntime? = null
        LinuxNative.setEngine(engine)
        try {
            URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
                val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar).build()
                val actualOwner = DirectResolutionCapture.create().also { owner = it }
                val operation = actualOwner.prepare(RuntimeProfile.HOTSPOT_JIT, policy, loader.loadClass("fixture.AddRuleOwner"), emptySet())
                val reviewed = buildReviewedOperation(policy, OperationAdapter.CALLABLE, operation.implementationSha256, operation.resourceGeneration, mapOf("entryPoint" to "call()I"))
                lateinit var actualRuntime: ManagedRuntime
                val effects = newLegacyEffects({
                    try {
                        stored.set(readAcquiredRuleset(actualRuntime))
                    } catch (problem: Throwable) {
                        seamFailure.compareAndSet(null, problem)
                    }
                }, {})
                actualRuntime = newManagedRuntime(InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL), effects = effects).also { runtime = it }
                val failure = runCatching { actualRuntime.prepare(reviewed, DomainLimits(1, 1), operation) }.exceptionOrNull()
                verifyDirectAddRuleOutcome(failure, actualRuntime, stored, seamFailure, state)
            }
        } finally {
            closeDirectTeardown(runtime, owner, original)
        }
    }

    private fun extractClaimedManagerDescriptors(
        directOwner: DirectResolutionCapture?,
        operation: PreparedOperationResources,
    ): Pair<FileDescriptor<*, FdState.Open, FdOwnership.Owned>, List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>> {
        val capture = directOwner?.capturedForTest() ?: return run {
            val artifactPath = operation.legacyArtifactForTest().path
            artifactPath.descriptor to operation.resources.grants.map { it.path.descriptor }
        }
        val artifactPath = checkNotNull(capture.root)
        val grants = capture.resources.grants.map { it.path.descriptor }
        return artifactPath.descriptor to grants
    }

    private fun legacyClaimedManager338(
        directory: Path,
        mode: ClaimedManagerMode,
    ) {
        val jar = compileFixtureJar(directory, "ClaimedManager", "claimed-manager.jar")
        val originalNative = LinuxNative.snapshot()
        val (engine, state) = createClaimedManagerEngine(originalNative, mode)
        LinuxNative.setEngine(engine)
        try {
            URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
                runClaimedManagerInLoader(jar, loader, originalNative, mode, state)
            }
        } finally {
            LinuxNative.setEngine(originalNative.engineIdentity as NativeEngine)
        }
    }

    private fun runClaimedManagerInLoader(
        jar: Path,
        loader: URLClassLoader,
        originalNative: NativeEngine,
        mode: ClaimedManagerMode,
        state: ClaimedManagerCloseState,
    ) {
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar).build()
        val selected = loader.loadClass("fixture.ClaimedManager")
        val directOwner = if (mode.direct) DirectResolutionCapture.create() else null
        val operation = directOwner?.prepare(RuntimeProfile.HOTSPOT_JIT, policy, selected, emptySet())
            ?: PreparedOperationResources.resolve(RuntimeProfile.HOTSPOT_JIT, policy, selected, emptySet())
        val (artifactFd, grants) = extractClaimedManagerDescriptors(directOwner, operation)
        state.targetSlot.set(artifactFd)
        if (mode.pendingSlot) {
            state.pendingFailure.set(
                capturePendingSlotFailureWithHook(policy, selected) { pendingOwner, next ->
                    val previous = readField(pendingOwner, "afterValidationPermit")
                    writeField(pendingOwner, "afterValidationPermit", next)
                    previous
                },
            )
        }
        val reviewed = buildReviewedOperation(policy, OperationAdapter.CALLABLE, operation.implementationSha256, operation.resourceGeneration, mapOf("entryPoint" to "call()I"))
        val original = AssertionError("after stored ruleset")
        var before = 0
        var ruleset: FileDescriptor<*, FdState.Open, FdOwnership.Owned>? = null
        lateinit var runtime: ManagedRuntime
        val effects = newLegacyEffects(
            {
                readAcquiredRuleset(runtime).also { actual ->
                    ruleset = actual
                    state.unknownRuleset.set(actual)
                }
                throw original
            },
            { if (++before == 1 && !mode.unknown && !mode.pendingSlot) throw AssertionError("before dispatch") },
        )
        runtime = newManagedRuntime(InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL), effects = effects)
        if (mode.direct) {
            state.beforeRulesetClose = {
                check(runCatching { operation.retireDirect(DirectClaimAction.ROLLBACK_RULESET) }.isFailure)
                check((grants + artifactFd).all { it.isLiveForIo() })
            }
        }
        val prepareFailure = runCatching { runtime.prepare(reviewed, DomainLimits(1, 1), operation) }.exceptionOrNull()
        if (mode.direct && prepareFailure !== original) {
            runtime.drain(fiveSeconds)
            directOwner?.close()
            error("direct manager failed before retained ruleset: $prepareFailure")
        }
        check(prepareFailure === original)
        val owned = grants + artifactFd
        when {
            mode.pendingSlot -> verifyClaimedManagerPendingSlotOutcome(jar, originalNative, runtime, operation, directOwner, grants, artifactFd, original, state.observed) {
                check(readField(readActiveLegacy(runtime), "resourcesStep").toString() == "UNKNOWN")
                val manager = readFieldFrom(ManagedRuntime::class.java, runtime, "managerThread") as AtomicReference<*>
                check((manager.get() as Thread).isAlive.not())
            }
            mode.unknown -> verifyClaimedManagerUnknownOutcome(jar, originalNative, runtime, operation, directOwner, owned, checkNotNull(ruleset), state.observed)
            else -> verifyClaimedManagerStandardOutcome(runtime, operation, owned, checkNotNull(ruleset), state.observed)
        }
    }

    private fun verifyForgedLegacyCarriers(
        runtime: ManagedRuntime,
        environment: InstallationEnvironment,
        effects: Any,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        storedCount: () -> Int,
    ): Any {
        val carrierConstructor = carrierClass.declaredConstructors.single().apply { isAccessible = true }
        val runtimeLock = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "lock"))
        val executor = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "manager"))
        val legacy = FrozenStackScoping.Legacy(DefaultStacktraceScopingPolicy)
        val requestClass = Class.forName("io.mazewall.enforcer.internal.execution.LegacyAcquisitionRequest")
        val forgedRequest = requestClass.declaredConstructors.single().apply { isAccessible = true }.newInstance(
            policy.definition,
            DomainLimits(1, 1),
            null,
            null,
            legacy,
            null,
            AtomicReference<Any>(),
            "forged",
        )
        val forged = runCatching {
            val control = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "legacyControl"))
            carrierConstructor.newInstance(runtime, control, LegacyOwnershipKey(), runtimeLock, executor, environment, effects, forgedRequest)
        }.exceptionOrNull()
        check(forged is java.lang.reflect.InvocationTargetException && forged.cause is IllegalStateException && storedCount() == 0) { "forged key must fail before acquisition" }
        val controlInterface = Class.forName("io.mazewall.enforcer.internal.execution.LegacyControlOps")
        val fakeControl = java.lang.reflect.Proxy
            .newProxyInstance(controlInterface.classLoader, arrayOf(controlInterface)) { _, _, _ -> error("forged control must not be invoked") }
        val realKey = checkNotNull(readFieldFrom(ManagedRuntime::class.java, runtime, "legacyOwnershipKey"))
        val foreignControl = runCatching { carrierConstructor.newInstance(runtime, fakeControl, realKey, runtimeLock, executor, environment, effects, forgedRequest) }.exceptionOrNull()
        check(foreignControl is java.lang.reflect.InvocationTargetException && foreignControl.cause is IllegalStateException && storedCount() == 0) { "foreign control must fail before acquisition" }
        return Unit
    }

    private fun invokeLegacyPrepare(
        runtime: ManagedRuntime,
        directory: Path,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        confined: Boolean,
    ): Throwable? =
        runCatching {
            if (!confined) {
                runtime.prepare(policy, DomainLimits(1, 1))
                return@runCatching
            }
            withConfinedHelperConfiguration(directory, policy) { configuration, legacy ->
                val method = ManagedRuntime::class.java
                    .getDeclaredMethod(
                    "prepareDefinition",
                    PolicyDefinition::class.java,
                    DomainLimits::class.java,
                    ReviewedOperationArtifact::class.java,
                    PreparedOperationResources::class.java,
                    legacy.javaClass,
                    ConfinedHelperConfiguration::class.java,
                ).apply { isAccessible = true }
                try {
                    method.invoke(runtime, policy.definition, DomainLimits(1, 1), null, null, legacy, configuration)
                } catch (failure: java.lang.reflect.InvocationTargetException) {
                    throw (failure.cause ?: failure)
                }
            }
        }.exceptionOrNull()

    private fun verifyRetainedLegacyCarrier(
        runtime: ManagedRuntime,
        policy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        original: Error,
        mode: LegacyAcquisitionMode,
        storedCount: Int,
        beforeCount: Int,
        closes: AtomicInteger,
    ): Pair<Any, PreparedResourceSet> {
        val slot = readActiveLegacy(runtime)
        val rejected = runCatching { runtime.prepare(policy, DomainLimits(1, 1)) }.exceptionOrNull()
        check(rejected is IllegalStateException && storedCount == 1) { "retained original acquisition must reject later claims" }
        val direct = runCatching { carrierClass.getDeclaredMethod("acquireAndCommit").invoke(slot) }.exceptionOrNull()
        check(direct is java.lang.reflect.InvocationTargetException && direct.cause is IllegalStateException && closes.get() == if (mode.unknown) 1 else 0) {
            "foreign thread cannot invoke original carrier effects"
        }
        val immediate = runtime.drain(Duration.ZERO)
        check(immediate is DrainReport.Incomplete && immediate.liveWorkers == 1 && immediate.unfinishedInvocations == 0 && immediate.cleanupFailure === original) {
            "zero-deadline drain must count the physically live original manager without inventing an unfinished invocation: $immediate"
        }
        if (!mode.unknown) {
            check(!(slot as LegacyAcquisition).awaitCleanup(Deadline.afterDuration(Duration.ofSeconds(1)), LegacyDrainPermit())) { "direct carrier call without a live drain must not reserve cleanup" }
            check(beforeCount == 1 && closes.get() == 0) { "expired drain must not dispatch a retry" }
        }
        val pins = readField(slot, "localResources") as PreparedResourceSet
        check(pins.grants.all { it.path.descriptor.isLiveForIo() }) { "original pins must remain owned until ruleset close is confirmed" }
        return slot to pins
    }

    private fun legacyAcquisition338(
        directory: Path,
        mode: LegacyAcquisitionMode,
    ) {
        val path = Files.writeString(directory.resolve("legacy-338"), "resource")
        val original: Error = if (mode.suppressionDisabled) NoSuppressionFatal() else AssertionError("after actual ruleset store")
        val beforeDispatch = AssertionError("before rollback dispatch")
        var stored = 0
        var before = 0
        val enteredSweep = CountDownLatch(1)
        val releaseSweep = CountDownLatch(1)
        val originalNative = LinuxNative.snapshot()
        val (engine, state) = createLegacyAcquisitionEngine(originalNative, mode.unknown, beforeDispatch)
        LinuxNative.setEngine(engine)
        lateinit var runtime: ManagedRuntime
        val effects = newLegacyEffects(
            {
                stored++
                state.manager.set(Thread.currentThread())
                state.token.set(readAcquiredRuleset(runtime))
                throw original
            },
            {
                before++
                if (!mode.unknown && before == 1) throw beforeDispatch
                if (mode.concurrent && before == 2) {
                    enteredSweep.countDown()
                    check(releaseSweep.await(5, TimeUnit.SECONDS)) { "bounded sweep barrier" }
                }
            },
        )
        val environment = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        runtime = newManagedRuntime(environment, effects = effects)
        try {
            val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(path).build()
            verifyForgedLegacyCarriers(runtime, environment, effects, policy) { stored }
            val failure = invokeLegacyPrepare(runtime, directory, policy, mode.confined)
            check(failure === original) { "actual manager must propagate the exact acquisition Error: $failure" }
            check(stored == 1 && before == 1) { "actual stored token and rollback boundary must be reached" }
            check(state.closes.get() == if (mode.unknown) 1 else 0) { "unexpected automatic ruleset close count" }
            val (slot, pins) = verifyRetainedLegacyCarrier(runtime, policy, original, mode, stored, before, state.closes)
            val reused = mutableListOf<PreparedPath>()
            try {
                if (mode.unknown) {
                    openReusedReplacement(path, originalNative, checkNotNull(state.token.get()).value, 128, reused)
                } else {
                    check(checkNotNull(state.token.get()).isLiveForIo()) { "no close was dispatched before explicit drain" }
                }
                val result = if (mode.concurrent) {
                    runConcurrentLegacyDrain(runtime, enteredSweep, releaseSweep, { before }, { state.closes.get() }) {
                        check(!(slot as LegacyAcquisition).awaitCleanup(Deadline.afterDuration(Duration.ofSeconds(10)), LegacyDrainPermit())) {
                            "foreign deadline and permit cannot enter a live drain cohort"
                        }
                    }
                } else {
                    runtime.drain(fiveSeconds)
                }
                verifyLegacyAcquisitionPostDrain(
                    mode,
                    runtime,
                    original,
                    beforeDispatch,
                    result,
                    state.token,
                    state.manager,
                    state.closes,
                    before,
                    pins,
                    { readField(slot, "rawCleanupFailure") },
                    { (carrierClass.getDeclaredMethod("retirementSnapshot").apply { isAccessible = true }.invoke(slot) as DomainDrainSnapshot).retired },
                )
            } finally {
                reused.forEach { it.close() }
            }
        } finally {
            releaseSweep.countDown()
            runtime.drain(fiveSeconds)
            LinuxNative.setEngine(originalNative.engineIdentity as NativeEngine)
        }
    }
}
