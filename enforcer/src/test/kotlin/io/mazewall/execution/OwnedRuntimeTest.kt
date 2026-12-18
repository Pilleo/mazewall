package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.FrozenStackScoping
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.OwnedInvocation
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import io.mazewall.enforcer.internal.supervisor.SupervisorPrewarmBudget
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import java.lang.invoke.MethodHandles
import java.lang.management.ManagementFactory
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Modifier
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class OwnedRuntimeTest : OwnedRuntimeTestBase() {
    @Test
    fun `canonical acquisition without helper support leaves helper owner absent`() {
        val owner = ManagedRuntime.newCanonicalAcquisition()
        try {
            owner.start(timeout, timeout)
            val field = owner.javaClass
                .getDeclaredField("helperManager")
                .apply { isAccessible = true }
            assertNull(field.get(owner))
        } finally {
            owner.close()
        }
    }

    @Test
    fun `failed owned helper startup remains unknown without replay`() {
        val property = SupervisorPrewarmBudget.PROPERTY
        val previous = System.getProperty(property)
        val cleanupCalls = AtomicInteger()
        val launcher = object : MockProcessLauncher() {
            override fun deleteIfExists(path: java.nio.file.Path): Boolean {
                cleanupCalls.incrementAndGet()
                return super.deleteIfExists(path)
            }
        }
        val daemon = SupervisorDaemonManager(engine, MockSocketManager(), launcher)
        val owner = ManagedRuntime.newCanonicalAcquisition()
        val state = owner.javaClass
            .getDeclaredField("state")
            .apply { isAccessible = true }
        val starting = CanonicalAcquisitionState.Starting
        state.set(owner, starting)
        owner.javaClass
            .getDeclaredField("startActor")
            .apply { isAccessible = true }
            .set(owner, Thread.currentThread())
        val start = owner.javaClass
            .getDeclaredMethod("startHelper", daemon.javaClass)
            .apply { isAccessible = true }
        try {
            System.setProperty(property, "15001")
            val failure = assertFailsWith<InvocationTargetException> { start.invoke(owner, daemon) }
            assertIs<IllegalArgumentException>(failure.cause)
            assertFalse(launcher.startProcessCalled)
            val rollbackCalls = cleanupCalls.get()
            assertTrue(rollbackCalls > 0)
            assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
            assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
            assertEquals(rollbackCalls, cleanupCalls.get())
        } finally {
            if (previous == null) System.clearProperty(property) else System.setProperty(property, previous)
        }
    }

    private data class DirectClaimContext(
        val runtime: ManagedRuntime,
        val publicOwner: PreparedResolutionOwner,
        val owner: DirectResolutionCapture,
        val operation: PreparedOperationResources,
        val reviewed: ReviewedOperationArtifact,
        val capturedEnv: InstallationEnvironment,
        val workerPolicy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        val workerJar: Path,
        val loader: URLClassLoader,
        val pin: FileDescriptor<*, *, *>,
        val hooks: DirectClaimHooks,
    )

    @Test
    fun `direct Legacy claim retains real ruleset and pins until physical worker exits`() {
        try {
            LinuxNative.resetToDefault()
            val real = LinuxNative.snapshot()
            val capability = RealPlatformProvider.getLandlockCapability()
            Assumptions.assumeTrue(capability is KernelCapability.Available && capability.value >= 3)
            val foreignCalls = AtomicInteger()
            val hooks = DirectClaimHooks()
            val foreign = createCountingForeignNativeEngine(real, foreignCalls)
            installDirectClaimNativeBoundary(real, capability, foreign, hooks, ::probeTypedGapAndSwapEngine)
            val jar = compileDirectWorkerJar(directDirectory)
            URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
                val workerPolicy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar).build()
                val publicOwner = PreparedResolutionOwner.create()
                val owner = PreparedResolutionOwner::class.java
                    .getDeclaredField("capture")
                    .apply { isAccessible = true }
                    .get(publicOwner) as DirectResolutionCapture
                try {
                    val operation = publicOwner.resolve(RuntimeProfile.HOTSPOT_JIT, workerPolicy, loader.loadClass("fixture.DirectWorker"), emptySet())
                    val reviewed = buildReviewedDirectWorker(workerPolicy, operation)
                    val capture = owner.javaClass
                        .getDeclaredField("captured")
                        .apply { isAccessible = true }
                        .get(owner)
                    val pin = (
                        capture.javaClass
                            .getDeclaredField("root")
                            .apply { isAccessible = true }
                            .get(capture) as PreparedPath
                        ).descriptor
                    val runtime = open()
                    hooks.activeRuntime.set(runtime)
                    try {
                        val ctx = DirectClaimContext(
                            runtime = runtime,
                            publicOwner = publicOwner,
                            owner = owner,
                            operation = operation,
                            reviewed = reviewed,
                            capturedEnv = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL),
                            workerPolicy = workerPolicy,
                            workerJar = jar,
                            loader = loader,
                            pin = pin,
                            hooks = hooks,
                        )
                        executeDirectClaimChecks(ctx, foreignCalls)
                    } finally {
                        runtime.drain(timeout)
                    }
                } finally {
                    owner.close()
                }
            }
        } finally {
            LinuxNative.setEngine(engine)
        }
    }

    private fun probeTypedGapAndSwapEngine(
        hooks: DirectClaimHooks,
        foreign: NativeEngine,
    ) {
        hooks.typedGap.set(true)
        try {
            val ownerRuntime = checkNotNull(hooks.activeRuntime.get())
            val control = ManagedRuntime::class.java
                .getDeclaredField("legacyControl")
                .apply { isAccessible = true }
                .get(ownerRuntime)
            val record = control.javaClass
                .getDeclaredField("active")
                .apply { isAccessible = true }
                .get(control)
            val shell = record.javaClass
                .getDeclaredField("landlock")
                .apply { isAccessible = true }
                .get(record) as PreparedLandlock
            hooks.gapReached.set(true)
            shell.prepareDirect()
        } catch (failure: Throwable) {
            hooks.gapFailure.set(failure)
        } finally {
            hooks.typedGap.set(false)
        }
        LinuxNative.setEngine(foreign)
        hooks.swapped.set(true)
    }

    private fun executeDirectClaimChecks(
        ctx: DirectClaimContext,
        foreignCalls: AtomicInteger,
    ) {
        val capturedEngine = LinuxNative.snapshot()
        verifyDirectRaceInterruptRetainsPin(ctx.workerPolicy, ctx.loader, ctx.reviewed, ctx.capturedEnv)
        val otherPolicy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(ctx.workerJar)
            .block(Syscall.CONNECT)
            .build()
        val wrongReview = buildReviewedDirectWorker(otherPolicy, ctx.operation)
        assertFailsWith<IllegalArgumentException> { ctx.runtime.prepare(wrongReview, DomainLimits(1, 1), ctx.operation) }
        assertTrue(ctx.pin.isLiveForIo())
        ctx.operation.validate()
        ctx.hooks.swapOnCreate.set(true)
        val domain = ctx.runtime.prepare(ctx.reviewed, DomainLimits(1, 1), ctx.operation)
        assertTrue(ctx.hooks.swapped.get())
        assertTrue(ctx.hooks.gapReached.get())
        assertIs<IllegalStateException>(ctx.hooks.gapFailure.get())
        assertEquals(0, ctx.hooks.nestedCreates.get())
        assertEquals(1L, domain.generation)
        val shell = domain.resource.javaClass
            .getDeclaredField("preparedLandlock")
            .apply { isAccessible = true }
            .get(domain.resource) as PreparedLandlock
        val ruleset = shell.javaClass
            .getDeclaredField("acquiredRuleset")
            .apply { isAccessible = true }
            .get(shell)
        val reentrantRejections = AtomicInteger()
        ctx.hooks.beforeClose.set { fd ->
            if (fd === ruleset) {
                assertFailsWith<IllegalStateException> { ctx.operation.retireDirect(DirectClaimAction.RETIRE_DOMAIN) }
                assertTrue(ctx.pin.isLiveForIo())
                reentrantRejections.incrementAndGet()
            }
        }
        val permit = verifyDirectPermitAndTransferConstraints(ctx, shell)
        val worker = ctx.runtime
            .submit(domain, Callable { Thread.currentThread() })
            .result()
            .toCompletableFuture()
            .get(5, TimeUnit.SECONDS)
        assertFalse(worker.isVirtual)
        val spoofResult = AtomicReference<Boolean>()
        val spoof = Thread.ofPlatform().name(worker.name).start { spoofResult.set(ctx.runtime.matchesDirectPermit(permit, ctx.operation, DirectClaimAction.APPLY_WORKER)) }
        spoof.join(2000)
        assertFalse(spoof.isAlive)
        assertEquals(false, spoofResult.get())
        verifyValidationHoldsRetirementAndRejectsDuplicate(ctx, domain, worker, ruleset)
        assertIs<DrainReport.Complete>(ctx.runtime.drain(timeout))
        assertFalse(worker.isAlive)
        assertFalse(ctx.pin.isLiveForIo())
        assertEquals(DirectResolutionCapture.Retirement.Transferred, ctx.owner.retire())
        assertFalse(ctx.runtime.matchesDirectPermit(permit, ctx.operation, DirectClaimAction.RETIRE_DOMAIN))
        val observed = synchronized(ctx.hooks.closes) { ctx.hooks.closes.toList() }
        assertTrue(observed.indexOfFirst { it === ruleset } >= 0)
        assertTrue(observed.indexOfFirst { it === ctx.pin } > observed.indexOfFirst { it === ruleset })
        assertEquals(1, observed.count { it === ruleset })
        assertEquals(1, observed.count { it === ctx.pin })
        assertEquals(1, reentrantRejections.get())
        assertEquals(0, foreignCalls.get(), "Captured engine must own all subsequent rule, worker and descriptor effects")
        verifySecondRuntimeUnknownCloseHistory(capturedEngine, ctx.workerPolicy, ctx.loader, ctx.hooks)
    }

    private fun verifyDirectRaceInterruptRetainsPin(
        workerPolicy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        loader: URLClassLoader,
        reviewed: ReviewedOperationArtifact,
        capturedEnv: InstallationEnvironment,
    ) {
        val raceOwner = DirectResolutionCapture.create()
        try {
            val raceOperation = raceOwner.prepare(RuntimeProfile.HOTSPOT_JIT, workerPolicy, loader.loadClass("fixture.DirectWorker"), emptySet())
            val raceCapture = raceOwner.javaClass
                .getDeclaredField("captured")
                .apply { isAccessible = true }
                .get(raceOwner)
            val racePin = (
                raceCapture.javaClass
                    .getDeclaredField("root")
                    .apply { isAccessible = true }
                    .get(raceCapture) as PreparedPath
                ).descriptor
            val raceConstructor = ManagedRuntime::class.java
                .getDeclaredConstructor(
                    RuntimeProfile::class.java,
                    InstallationEnvironment::class.java,
                    Duration::class.java,
                    Duration::class.java,
                ).apply { isAccessible = true }
            val raceRuntime = raceConstructor.newInstance(RuntimeProfile.HOTSPOT_JIT, capturedEnv, timeout, timeout)
            val raceEntered = CountDownLatch(1)
            val releaseRace = CountDownLatch(1)
            val raceDone = CountDownLatch(1)
            val raceFailure = AtomicReference<Throwable?>()
            val callerInterrupted = AtomicBoolean()
            val raceHook = raceOwner.javaClass.getDeclaredField("afterValidationPermit").apply { isAccessible = true }
            val originalRaceHook = raceHook.get(raceOwner)
            raceHook.set(
                raceOwner,
                {
                    raceEntered.countDown()
                    awaitUninterruptibly(releaseRace)
                },
            )
            val caller = Thread.ofPlatform().start {
                try {
                    raceRuntime.prepare(reviewed, DomainLimits(1, 1), raceOperation)
                } catch (failure: Throwable) {
                    raceFailure.set(failure)
                    callerInterrupted.set(Thread.currentThread().isInterrupted)
                } finally {
                    raceDone.countDown()
                }
            }
            try {
                assertTrue(raceEntered.await(5, TimeUnit.SECONDS))
                assertFailsWith<DirectPendingException> { raceOperation.close() }
                caller.interrupt()
                assertTrue(raceDone.await(5, TimeUnit.SECONDS))
                assertIs<InterruptedException>(raceFailure.get())
                assertTrue(callerInterrupted.get())
                assertIs<DrainReport.Incomplete>(raceRuntime.drain(Duration.ofMillis(30)))
                assertTrue(racePin.isLiveForIo())
            } finally {
                releaseRace.countDown()
                caller.interrupt()
                caller.join(5000)
                raceRuntime.drain(timeout)
                raceHook.set(raceOwner, originalRaceHook)
                raceOwner.close()
            }
            assertFalse(caller.isAlive)
            assertFalse(racePin.isLiveForIo())
        } finally {
            raceOwner.close()
        }
    }

    private fun awaitUninterruptibly(latch: CountDownLatch) {
        var interrupted = false
        while (true) {
            try {
                latch.await()
                break
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    private fun verifyDirectPermitAndTransferConstraints(
        ctx: DirectClaimContext,
        shell: PreparedLandlock,
    ): Any {
        val permit = ctx.owner.javaClass
            .getDeclaredField("claimedPermit")
            .apply { isAccessible = true }
            .get(ctx.owner)
        assertFalse(ctx.runtime.matchesDirectPermit(Any(), ctx.operation, DirectClaimAction.APPLY_WORKER))
        assertFalse(ctx.runtime.matchesDirectPermit(permit, ctx.operation, DirectClaimAction.APPLY_WORKER))
        val permitClass = permit.javaClass
        val originalRecord = permitClass.getDeclaredField("acquisition").apply { isAccessible = true }.get(permit)
        val originalEnvironment = permitClass.getDeclaredField("environment").apply { isAccessible = true }.get(permit)
        val originalAbi = permitClass.getDeclaredField("abi").apply { isAccessible = true }.getInt(permit)
        val originalGate = permitClass.getDeclaredField("gate").apply { isAccessible = true }.get(permit)
        val forged = permitClass.declaredConstructors
            .single()
            .apply { isAccessible = true }
            .newInstance(ctx.runtime, originalRecord, ctx.operation, originalEnvironment, originalAbi, originalGate)
        assertFalse(ctx.runtime.matchesDirectPermit(forged, ctx.operation, DirectClaimAction.CLAIM))
        assertFailsWith<IllegalStateException> { shell.requireAcquisitionReady() }
        var callbackCalls = 0
        assertFailsWith<IllegalStateException> {
            shell.mapRetainedAcquisition(LinuxNative.SyscallResult.Error(22, -1L)) { callbackCalls++ }
        }
        assertFailsWith<IllegalStateException> {
            PreparedLandlock.prepareRetainedWithPostStore(ctx.workerPolicy.definition, ctx.capturedEnv, shell) { callbackCalls++ }
        }
        assertEquals(0, callbackCalls)
        ctx.publicOwner.close()
        ctx.operation.close()
        assertEquals(PreparedResolutionRetirement.Transferred(null), ctx.publicOwner.retirement())
        assertEquals(PreparedResolutionRetirement.Transferred(null), ctx.publicOwner.retryRetirement())
        assertEquals(DirectResolutionCapture.Retirement.Transferred, ctx.owner.retire())
        assertTrue(ctx.pin.isLiveForIo())
        ctx.operation.validate()
        val constructor = ManagedRuntime::class.java
            .getDeclaredConstructor(
                RuntimeProfile::class.java,
                InstallationEnvironment::class.java,
                Duration::class.java,
                Duration::class.java,
            ).apply { isAccessible = true }
        val other = constructor.newInstance(RuntimeProfile.HOTSPOT_JIT, ctx.capturedEnv, timeout, timeout)
        try {
            assertFalse(other.matchesDirectPermit(permit, ctx.operation, DirectClaimAction.CLAIM))
            assertFailsWith<IllegalStateException> { other.prepare(ctx.reviewed, DomainLimits(1, 1), ctx.operation) }
            assertTrue(ctx.pin.isLiveForIo())
        } finally {
            other.drain(timeout)
        }
        return permit
    }

    private fun verifyValidationHoldsRetirementAndRejectsDuplicate(
        ctx: DirectClaimContext,
        domain: InProcessDomain,
        worker: Thread,
        ruleset: Any,
    ) {
        val validationEntered = CountDownLatch(1)
        val releaseValidation = CountDownLatch(1)
        val validationFailure = AtomicReference<Throwable?>()
        val validationHook = ctx.owner.javaClass
            .getDeclaredField("afterValidationPermit")
            .apply { isAccessible = true }
        val previousHook = validationHook.get(ctx.owner)
        validationHook.set(
            ctx.owner,
            {
                validationEntered.countDown()
                check(releaseValidation.await(5, TimeUnit.SECONDS))
            },
        )
        val validator = Thread.ofPlatform().start {
            try {
                ctx.operation.validate()
            } catch (failure: Throwable) {
                validationFailure.set(failure)
            }
        }
        try {
            assertTrue(validationEntered.await(5, TimeUnit.SECONDS))
            domain.resource.fail(IllegalStateException("controlled retirement while runtime remains open"))
            worker.join(2000)
            assertFalse(worker.isAlive)
            val ownerGate = ctx.owner.javaClass
                .getDeclaredField("gate")
                .apply { isAccessible = true }
                .get(ctx.owner)
            val reserved = ctx.owner.javaClass
                .getDeclaredField("runtimeRetirementReserved")
                .apply { isAccessible = true }
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (!synchronized(ownerGate) { reserved.getBoolean(ctx.owner) } && System.nanoTime() < deadline) Thread.yield()
            assertTrue(synchronized(ownerGate) { reserved.getBoolean(ctx.owner) })
            assertDuplicateDirectClaimRejected(ctx, releaseValidation)
            assertIs<DrainReport.Incomplete>(ctx.runtime.drain(Duration.ofMillis(30)))
            worker.join(2000)
            assertFalse(worker.isAlive)
            assertIs<DrainReport.Incomplete>(ctx.runtime.drain(Duration.ofMillis(30)))
            assertTrue(ctx.pin.isLiveForIo())
            assertTrue(synchronized(ctx.hooks.closes) { ctx.hooks.closes.none { it === ruleset } })
        } finally {
            releaseValidation.countDown()
            validator.join(5000)
            validationHook.set(ctx.owner, previousHook)
        }
        assertFalse(validator.isAlive)
        assertNull(validationFailure.get())
    }

    private fun assertDuplicateDirectClaimRejected(
        ctx: DirectClaimContext,
        releaseValidation: CountDownLatch,
    ) {
        val duplicateFailure = AtomicReference<Throwable?>()
        val duplicateDone = CountDownLatch(1)
        val duplicate = Thread.ofPlatform().start {
            try {
                ctx.runtime.prepare(ctx.reviewed, DomainLimits(1, 1), ctx.operation)
            } catch (failure: Throwable) {
                duplicateFailure.set(failure)
            } finally {
                duplicateDone.countDown()
            }
        }
        try {
            assertTrue(duplicateDone.await(3, TimeUnit.SECONDS), "Same-runtime duplicate claim must not deadlock retirement")
            assertIs<IllegalStateException>(duplicateFailure.get())
            assertTrue(ctx.pin.isLiveForIo())
        } finally {
            if (duplicateDone.count == 0L) duplicate.join(2000)
            if (duplicate.isAlive) {
                duplicate.interrupt()
                releaseValidation.countDown()
                duplicate.join(5000)
            }
            check(!duplicate.isAlive)
        }
    }

    private fun verifySecondRuntimeUnknownCloseHistory(
        capturedEngine: NativeEngine,
        workerPolicy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        loader: URLClassLoader,
        hooks: DirectClaimHooks,
    ) {
        LinuxNative.setEngine(capturedEngine)
        val runtimeOwner = ManagedRuntimeAcquisitionOwner.create()
        val secondRuntime = runtimeOwner.start(timeout, timeout)
        val secondOwner = PreparedResolutionOwner.create()
        val secondOperation = secondOwner.resolve(RuntimeProfile.HOTSPOT_JIT, workerPolicy, loader.loadClass("fixture.DirectWorker"), emptySet())
        val secondReviewed = buildReviewedDirectWorker(workerPolicy, secondOperation)
        val secondDomain = secondRuntime.prepare(secondReviewed, DomainLimits(1, 1), secondOperation)
        val secondShell = secondDomain.resource.javaClass
            .getDeclaredField("preparedLandlock")
            .apply { isAccessible = true }
            .get(secondDomain.resource)
        val secondRuleset = secondShell.javaClass
            .getDeclaredField("acquiredRuleset")
            .apply { isAccessible = true }
            .get(secondShell)
        val closeFailure = AssertionError("real close completed before failure")
        hooks.afterClose.set { if (it === secondRuleset) throw closeFailure }
        try {
            val outcome = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(runtimeOwner.retire(timeout))
            assertSame(closeFailure, outcome.history)
            assertSame(closeFailure, assertFailsWith<AssertionError> { runtimeOwner.close() })
            repeat(2) { assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(runtimeOwner.retire(timeout)) }
            assertEquals(1, synchronized(hooks.closes) { hooks.closes.count { it === secondRuleset } })
        } finally {
            hooks.afterClose.set(null)
            secondOwner.close()
        }
    }

    @Test
    fun `a domain dropped from the runtime map still submits while the runtime is open`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val shared = ManagedRuntime::class.java
                .getDeclaredField("shared")
                .apply { isAccessible = true }
                .get(runtime)

            @Suppress("UNCHECKED_CAST")
            val domains = shared.javaClass
                .getDeclaredField("domains")
                .apply { isAccessible = true }
                .get(shared) as MutableMap<Long, Any>
            assertTrue(domains.remove(domain.generation) != null)
            assertEquals(ExecutionDiagnosticState.READY, domain.diagnostics().state)
            assertEquals(
                7,
                runtime
                    .submit(domain, Callable { 7 })
                    .result()
                    .toCompletableFuture()
                    .get(5, TimeUnit.SECONDS),
            )
            domains[domain.generation] = domain.resource
            assertEquals(DrainReport.Complete, runtime.drain(timeout))
            assertEquals(ExecutionDiagnosticState.CLOSED, domain.diagnostics().state)
            val closed = assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
            assertEquals("Runtime is not admitting", closed.message)
        }
    }

    @Test
    fun `custom scoping captures once on caller before readiness and freezes handler membership`() {
        open().use { runtime ->
            val caller = Thread.currentThread()
            val reads = AtomicInteger()
            val handlers = mutableMapOf<Syscall, ScopingHandler>()
            val scoping = object : StacktraceScopingPolicy {
                override val handlers: Map<Syscall, ScopingHandler>
                    get() {
                        assertTrue(Thread.currentThread() === caller)
                        reads.incrementAndGet()
                        return handlers
                    }
            }
            engine.process.onPrctl = { command ->
                if (command is PrctlCommand.SetNoNewPrivs) handlers[Syscall.GETPID] = { _, _, _ -> true }
                LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
            }
            val domain = runtime.prepare(policy(), DomainLimits(1, 1), scoping)
            val resource = domain.resource
            val frozen = resource.javaClass.getDeclaredField("scoping").let {
                it.isAccessible = true
                it.get(resource) as FrozenStackScoping.Legacy
            }
            assertEquals(1, reads.get())
            assertTrue(handlers.isNotEmpty())
            val observed = AtomicReference<FrozenStackScoping>()
            val handle = runtime.submit(
                domain,
                Callable {
                    observed.set(RuntimeWorkerContext.scoping)
                    Thread.currentThread()
                },
            )
            val worker = handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
            assertSame(frozen, observed.get())
            assertTrue(worker !== caller)
            assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals(DrainReport.Complete, runtime.drain(timeout))
            assertFalse(worker.isAlive)
        }
    }

    @Test
    fun `owned domain has no synthetic raw phase setter`() {
        val names = OwnedDomain::class.java.declaredMethods.map { it.name }
        assertFalse(names.any { it == "access\$setPhase\$p" })
        assertFalse(names.any { it == "access\$getPending\$p" })
        assertFalse(names.any { it.contains("liveCancellationPermit", ignoreCase = true) })
        val invocationNames = OwnedInvocation::class.java.declaredMethods.map { it.name }
        assertFalse(invocationNames.any { it.contains("cancellationPermit", ignoreCase = true) })
    }

    @Test
    fun `public synthetic runtime constructor cannot admit a domain before baseline`() {
        val constructor = ManagedRuntime::class.java.getConstructor(
            RuntimeProfile::class.java,
            Duration::class.java,
            Duration::class.java,
            kotlin.jvm.internal.DefaultConstructorMarker::class.java,
        )
        val runtime = constructor.newInstance(RuntimeProfile.HOTSPOT_JIT, timeout, timeout, null)
        try {
            assertFailsWith<RejectedExecutionException> { runtime.prepare(policy(), DomainLimits(1, 1)) }
            val managerThread = ManagedRuntime::class.java.getDeclaredField("managerThread").apply { isAccessible = true }
            assertNull((managerThread.get(runtime) as AtomicReference<*>).get())
        } finally {
            runtime.drain(timeout)
        }
    }

    @Test
    fun `static scoping boundary rejects another original runtime state`() {
        val constructor = ManagedRuntime::class.java.getConstructor(
            RuntimeProfile::class.java,
            Duration::class.java,
            Duration::class.java,
            kotlin.jvm.internal.DefaultConstructorMarker::class.java,
        )
        val first = constructor.newInstance(RuntimeProfile.HOTSPOT_JIT, timeout, timeout, null)
        val second = constructor.newInstance(RuntimeProfile.HOTSPOT_JIT, timeout, timeout, null)
        try {
            val shared = ManagedRuntime::class.java
                .getDeclaredField("shared")
                .apply { isAccessible = true }
                .get(second)
            val boundary = Class
                .forName("io.mazewall.enforcer.api.execution.ManagedRuntime\$ScopingFailureBoundary")
                .getDeclaredConstructor(ManagedRuntime::class.java, shared.javaClass, Any::class.java)
                .apply { isAccessible = true }
            val originalPermit = ManagedRuntime::class.java
                .getDeclaredField("operationsPermit")
                .apply { isAccessible = true }
                .get(first)
            val failure = assertFailsWith<InvocationTargetException> { boundary.newInstance(first, shared, originalPermit) }
            assertIs<IllegalStateException>(failure.cause)
            assertEquals(DrainReport.Complete, first.drain(timeout))
            assertEquals(DrainReport.Complete, second.drain(timeout))
        } finally {
            first.drain(timeout)
            second.drain(timeout)
        }
    }

    @Test
    fun `clearing a reflected domain map cannot complete a live worker`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        val domain = runtime.prepare(policy(), DomainLimits(1, 1))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        try {
            runtime.submit(
                domain,
                Callable {
                    entered.countDown()
                    while (release.count > 0) {
                        try {
                            release.await()
                        } catch (_: InterruptedException) {
                        }
                    }
                    42
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val exposed = runtime.javaClass.methods.filter { method ->
                method.parameterCount == 0 && (method.name == "access\$getDomains\$p" || MutableMap::class.java.isAssignableFrom(method.returnType))
            }
            assertTrue(exposed.isEmpty(), "domain map must not be reachable without setAccessible")
            for (method in exposed) {
                (method.invoke(runtime) as MutableMap<*, *>).clear()
            }
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofMillis(200)))
        } finally {
            release.countDown()
        }
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        owner.close()
    }

    @Test
    fun `Java try with resources retains startup Error without self suppression`() {
        val source = Files.writeString(
            directDirectory.resolve("OwnerTry.java"),
            "public class OwnerTry { public static void run(AutoCloseable c, Runnable r) throws Exception { try (c) { r.run(); } } }",
        )
        assertEquals(
            0,
            javax.tools.ToolProvider
                .getSystemJavaCompiler()
                .run(null, null, null, "-d", directDirectory.toString(), source.toString()),
        )
        val failure = AssertionError("Java startup fatal")
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.SetNoNewPrivs) throw failure
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        URLClassLoader(arrayOf(directDirectory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val method = loader.loadClass("OwnerTry").getMethod("run", AutoCloseable::class.java, Runnable::class.java)
            val thrown = assertFailsWith<InvocationTargetException> {
                method.invoke(null, owner, Runnable { owner.start(timeout, timeout) })
            }
            assertSame(failure, thrown.cause)
            assertFalse(failure.suppressed.any { it === failure })
            val suppressed = failure.suppressed.filterIsInstance<RuntimeAcquisitionUnknownException>().single()
            assertSame(failure, suppressed.cause)
            assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
            assertSame(failure, assertFailsWith<RuntimeAcquisitionUnknownException> { owner.close() }.cause)
            val protocol = owner.javaClass
                .getDeclaredField("protocol")
                .apply { isAccessible = true }
                .get(owner)
            assertTrue(
                protocol.javaClass
                    .getDeclaredField("physicalComplete")
                    .apply { isAccessible = true }
                    .getBoolean(protocol),
            )
        }
    }

    @Test
    fun `original runtime state is not exposed through ordinary same package reflection`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        try {
            val stateType = Class.forName("io.mazewall.enforcer.api.execution.ManagedRuntime\$RuntimeState")
            val shared = ManagedRuntime::class.java.getDeclaredField("shared")
            val operationsField = ManagedRuntime::class.java.getDeclaredField("operations")
            assertFailsWith<IllegalAccessException> { shared.get(runtime) }
            assertFailsWith<IllegalAccessException> { operationsField.get(runtime) }
            val accessor = ManagedRuntime::class.java.getMethod("access\$getOperations\$p", ManagedRuntime::class.java)
            val operations = accessor.invoke(null, runtime)
            val operationsShared = operations.javaClass.getDeclaredField("shared")
            assertFailsWith<IllegalAccessException> { operationsShared.get(operations) }
            val visibleMethods = ManagedRuntime::class.java.declaredMethods + operations.javaClass.declaredMethods
            assertTrue(
                visibleMethods.none {
                    !Modifier.isPrivate(it.modifiers) &&
                        it.returnType == stateType
                },
            )
        } finally {
            owner.close()
        }
    }

    @Test
    fun `runtime operations reject foreign permit through ordinary same package lookup`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        try {
            val holder = Class.forName("io.mazewall.enforcer.api.execution.ManagedRuntime\$RuntimeOperations")
            val accessor = ManagedRuntime::class.java.getMethod("access\$getOperations\$p", ManagedRuntime::class.java)
            val actual = accessor.invoke(null, runtime)
            val admission = MethodHandles
                .lookup()
                .unreflect(holder.getDeclaredMethod("requireAdmission", Any::class.java))
            assertFailsWith<IllegalStateException> { admission.invokeWithArguments(actual, Any()) }
            assertFailsWith<NullPointerException> { admission.invokeWithArguments(actual, null) }
            val terminated = MethodHandles
                .lookup()
                .unreflect(holder.getDeclaredMethod("managerTerminated", Any::class.java))
            assertEquals(false, terminated.invokeWithArguments(actual, Any()))
            val nativeCalls = AtomicInteger()
            engine.process.onPrctl = { command ->
                nativeCalls.incrementAndGet()
                LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
            }
            val installer = MethodHandles.lookup().unreflect(
                holder.getDeclaredMethod("installInitialBaseline", Any::class.java, Policy::class.java),
            )
            assertFailsWith<IllegalStateException> { installer.invokeWithArguments(actual, Any(), Policy.NO_EXEC_HOTSPOT) }
            assertEquals(0, nativeCalls.get())
            assertFailsWith<IllegalAccessException> {
                MethodHandles
                    .lookup()
                    .findGetter(holder, "permit", Any::class.java)
            }
            assertIs<ManagedRuntimeAcquisitionStatus.Active>(owner.status())
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            assertEquals(
                42,
                runtime
                    .submit(domain, Callable { 42 })
                    .result()
                    .toCompletableFuture()
                    .get(5, TimeUnit.SECONDS),
            )
        } finally {
            owner.close()
        }
    }

    @Test
    fun `synthetic canonical constructor refuses a foreign permit before bootstrap`() {
        val canonical = ManagedRuntime.newCanonicalAcquisition()
        val ctor = ManagedRuntime::class.java.getConstructor(
            canonical.javaClass,
            Any::class.java,
            Duration::class.java,
            Duration::class.java,
            kotlin.jvm.internal.DefaultConstructorMarker::class.java,
        )
        val calls = AtomicInteger()
        engine.process.onPrctl = {
            calls.incrementAndGet()
            LinuxNative.SyscallResult.Success(0L)
        }
        val failure = assertFailsWith<InvocationTargetException> {
            ctor.newInstance(canonical, Any(), timeout, timeout, null)
        }
        assertIs<IllegalStateException>(failure.cause)
        assertEquals(0, calls.get())
    }

    @Test
    fun `owner retirement winning its gate prevents queued manager baseline dispatch`() {
        val calls = AtomicInteger()
        engine.process.onPrctl = { command ->
            calls.incrementAndGet()
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val protocol = owner.javaClass
            .getDeclaredField("protocol")
            .apply { isAccessible = true }
            .get(owner)
        val gate = protocol.javaClass
            .getDeclaredField("gate")
            .apply { isAccessible = true }
            .get(protocol)
        synchronized(gate) {
            assertFailsWith<TimeoutException> { owner.start(Duration.ofMillis(100), Duration.ofMillis(100)) }
            val original = protocol.javaClass
                .getDeclaredField("original")
                .apply { isAccessible = true }
                .get(protocol)
            val managerRef = ManagedRuntime::class.java
                .getDeclaredField("managerThread")
                .apply { isAccessible = true }
                .get(original) as AtomicReference<*>
            val manager = managerRef.get() as Thread
            val threadBean = ManagementFactory.getThreadMXBean()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            var info = threadBean.getThreadInfo(manager.threadId())
            while (info?.threadState != Thread.State.BLOCKED && System.nanoTime() < deadline) {
                Thread.yield()
                info = threadBean.getThreadInfo(manager.threadId())
            }
            assertTrue(manager.isAlive)
            assertEquals(Thread.State.BLOCKED, info?.threadState)
            assertEquals(System.identityHashCode(gate), info?.lockInfo?.identityHashCode)
            assertEquals(Thread.currentThread().threadId(), info?.lockOwnerId)
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofMillis(100)))
            assertEquals(0, calls.get())
        }
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        assertEquals(0, calls.get())
    }
}
