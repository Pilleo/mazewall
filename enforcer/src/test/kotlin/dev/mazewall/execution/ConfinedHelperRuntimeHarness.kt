package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.OperationAdapter
import dev.mazewall.enforcer.api.OperationBinding
import dev.mazewall.enforcer.api.OperationPolicyDocument
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.ReviewedOperationArtifact
import dev.mazewall.enforcer.api.TrustedPolicyReview
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner
import dev.mazewall.enforcer.internal.execution.HelperSupportLifetime
import dev.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.readString
import dev.mazewall.ffi.networking.ConfinedHelperControlTest
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeNetworking
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.net.URLClassLoader
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertIs

internal val compiledDrainOperationJar: ByteArray by lazy {
    val work = Files.createTempDirectory("mazewall-drain-operation-")
    try {
        val source = work.resolve("Operation.java")
        Files.writeString(source, "package fixture; public class Operation { public int call() { return 42; } }")
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", work.toString(), source.toString()))
        val buffer = ByteArrayOutputStream()
        JarOutputStream(buffer).use {
            it.putNextEntry(JarEntry("fixture/Operation.class"))
            it.write(Files.readAllBytes(work.resolve("fixture/Operation.class")))
            it.closeEntry()
        }
        buffer.toByteArray()
    } finally {
        work.toFile().deleteRecursively()
    }
}

internal fun buildDrainObservationFrame(
    serial: Long,
    deadlineNanos: Long,
    tid: Int,
    syscallNr: Int = 257,
): ByteArray =
    ByteBuffer
        .allocate(104)
        .putInt(0x4d574f42)
        .putInt(1)
        .putInt(1)
        .putInt(104)
        .putLong(serial)
        .putLong(77L)
        .putLong(deadlineNanos)
        .putInt(tid)
        .putInt(syscallNr)
        .putInt(0xc000003e.toInt())
        .putInt(0)
        .apply { repeat(6) { putLong(it.toLong()) } }
        .array()

/**
 * Shared zero-reflection fixture harness for confined-helper runtime drain tests and probes.
 * Real runtime, owners, sockets and resource pins; only irreversible installs and H effects are controlled.
 */
internal abstract class ConfinedHelperRuntimeHarness {
    @TempDir lateinit var directory: Path
    protected val timeout: Duration = Duration.ofSeconds(5)
    protected val installs = AtomicInteger()
    protected var beforeNative: (Long) -> Unit = {}
    protected var beforePeerCredentials: () -> Unit = {}
    protected var beforeConnect: () -> Unit = {}
    protected var onSeccompInstall: (Thread) -> Unit = {}
    protected lateinit var previousNative: NativeEngine
    protected val injectOwnedCloseError = AtomicBoolean()
    protected val countOwnedCloses = AtomicBoolean()
    protected val fatalOwnedClose = AtomicReference<Error?>()
    protected val fatalOwnedCloseObserved = AtomicBoolean()
    protected val ownedCloseCalls = AtomicInteger()
    protected val targetRuleset = AtomicReference<Any>()
    protected val rulesetCloseFailure = AtomicReference<Error>()
    protected val rulesetCloseCalls = AtomicInteger()
    protected var skipFixtureResourceClose = false
    protected val supportOpenPath = AtomicReference<String>()
    protected val otherSupportOpenPath = AtomicReference<String>()
    protected val otherSupportFd = AtomicLong(-1)
    protected val otherSupportToken = AtomicReference<Any>()
    protected val otherSupportCloseCalls = AtomicInteger()
    protected val supportCloseOrder = CopyOnWriteArrayList<String>()
    protected val otherSupportCloseSucceeded = AtomicBoolean()
    protected var beforeSupportOpen: (String) -> Unit = {}
    protected val supportFd = AtomicLong(-1)
    protected val supportCloseCalls = AtomicInteger()
    protected val supportToken = AtomicReference<Any>()
    protected val injectSupportCloseError = AtomicBoolean()
    protected val supportCloseThrow = AtomicReference<Throwable>()

    @BeforeEach
    fun nativeBoundary() {
        previousNative = LinuxNative.engineIdentity as NativeEngine
        val real = LinuxNative.snapshot()
        val raw = object : RawSyscallOperations by real.raw {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                beforeNative(nr)
                if (nr == Arch.current()[Syscall.GETSOCKOPT].toLong() && a2.asLong == 1L && a3.asLong == 17L) beforePeerCredentials()
                return when (nr) {
                    Arch.current().seccompSyscallNumber.toLong() -> {
                        installs.incrementAndGet()
                        onSeccompInstall(Thread.currentThread())
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> LinuxNative.SyscallResult.Success(0L)
                    else -> real.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
            }

            override fun syscall4(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
            ) = syscall(nr, a1, a2, a3, a4, NativeArg.LongArg(0), NativeArg.LongArg(0))
        }
        LinuxNative.setEngine(object : NativeEngine by real {
            override val raw = raw
            override val networking = object : NativeNetworking by real.networking {
                override fun connect(
                    sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    addr: ManagedSegment,
                    addrlen: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    beforeConnect()
                    return real.networking.connect(sockfd, addr, addrlen)
                }
            }
            override val fileSystem = object : NativeFileSystem by real.fileSystem {
                override fun open(
                    path: ManagedSegment,
                    flags: OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val requested = path.readString(0)
                    beforeSupportOpen(requested)
                    val result = real.fileSystem.open(path, flags)
                    if (requested == supportOpenPath.get() && result is LinuxNative.SyscallResult.Success) {
                        check(supportFd.compareAndSet(-1, result.value))
                    }
                    if (requested == otherSupportOpenPath.get() && result is LinuxNative.SyscallResult.Success) {
                        check(otherSupportFd.compareAndSet(-1, result.value))
                    }
                    return result
                }

                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (countOwnedCloses.get()) ownedCloseCalls.incrementAndGet()
                    if (fd.value.toLong() == supportFd.get() && supportToken.get() == null) supportToken.compareAndSet(null, fd)
                    val supportTarget = supportToken.get() === fd
                    if (supportTarget) {
                        supportCloseCalls.incrementAndGet()
                        supportCloseOrder.add("target")
                    }
                    if (fd.value.toLong() == otherSupportFd.get() && otherSupportToken.get() == null) otherSupportToken.compareAndSet(null, fd)
                    if (otherSupportToken.get() === fd) {
                        otherSupportCloseCalls.incrementAndGet()
                        supportCloseOrder.add("other")
                    }
                    val target = targetRuleset.get() === fd
                    if (target) rulesetCloseCalls.incrementAndGet()
                    val actual = real.fileSystem.close(fd)
                    if (otherSupportToken.get() === fd) {
                        check(actual is LinuxNative.SyscallResult.Success)
                        otherSupportCloseSucceeded.set(true)
                    }
                    if (target) {
                        check(actual is LinuxNative.SyscallResult.Success) { "Target ruleset close did not succeed before injection" }
                        rulesetCloseFailure.getAndSet(null)?.let { throw it }
                    }
                    fatalOwnedClose.getAndSet(null)?.let { fatal ->
                        check(actual is LinuxNative.SyscallResult.Success)
                        fatalOwnedCloseObserved.set(true)
                        throw fatal
                    }
                    if (supportTarget) {
                        supportCloseThrow.getAndSet(null)?.let {
                            check(actual is LinuxNative.SyscallResult.Success)
                            throw it
                        }
                    }
                    if (injectOwnedCloseError.compareAndSet(true, false) || (supportTarget && injectSupportCloseError.compareAndSet(true, false))) {
                        check(actual is LinuxNative.SyscallResult.Success)
                        return LinuxNative.SyscallResult.Error(5, -1L)
                    }
                    return actual
                }
            }
            override val process = object : NativeProcess by real.process {
                override fun prctl(command: PrctlCommand) = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(if (command is PrctlCommand.GetSeccomp) 2 else 0)
            }
        })
        Platform.setProvider(object : PlatformProvider by RealPlatformProvider {
            override fun getOsName() = "Linux"

            override fun hasKernelSeccompSupport() = true

            override fun checkSeccompSanity() = LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(22, -1L)

            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(8)

            override fun probeSeccompTsync() = true

            override fun probeSeccompUserNotif() = true

            override fun probeCetSupported() = false
        })
    }

    @AfterEach
    fun resetNative() {
        LinuxNative.setEngine(previousNative)
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }

    protected fun observations(parent: Boolean): HelperSecurityObservation {
        val leader = ProcessHandle.current().pid().toString()
        return HelperSecurityObservation(readBounded = { path, limit ->
            val original = Files.newInputStream(path).use { it.readNBytes(limit + 1) }
            if (path.fileName.toString() != "status" || (path.parent.fileName.toString() != leader) != parent) {
                original
            } else {
                original
                    .toString(Charsets.UTF_8)
                    .lineSequence()
                    .joinToString("\n") { line ->
                        when (line.substringBefore(':')) {
                            "NoNewPrivs" -> "NoNewPrivs:\t1"
                            "Seccomp" -> "Seccomp:\t2"
                            "Seccomp_filters" -> "Seccomp_filters:\t${line.substringAfter(':').trim().toLong() + 1}"
                            else -> line
                        }
                    }.toByteArray()
            }
        })
    }

    protected fun implementationJar(): Path {
        val jar = directory.resolve("operation.jar")
        if (!Files.isRegularFile(jar)) {
            Files.write(jar, compiledDrainOperationJar)
        }
        return jar
    }

    private class HarnessResources(
        val relay: ConfinedHelperControlTest.RelayFixture,
        val endpoint: ConfinedHelperControlTest.RelayFixture.Endpoint,
        val loader: URLClassLoader,
        val resources: PreparedOperationResources,
        val reviewed: ReviewedOperationArtifact,
        val support: List<ReviewedHelperSupport>,
    )

    private fun openHarnessResources(sharedObservations: HelperSecurityObservation?): HarnessResources {
        val jar = implementationJar()
        val relay = ConfinedHelperControlTest.RelayFixture(directory, observations(parent = false), sharedObservations = sharedObservations)
        try {
            val endpoint = relay.Endpoint()
            try {
                val loader = URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader())
                try {
                    val policy = WorkerPolicyBuilder
                        .denyList()
                        .allowFsRead(relay.roots[0].requested)
                        .allowFsRead(relay.roots[1].requested)
                        .allowFsRead(jar)
                        .block(Syscall.CONNECT)
                        .build()
                    val resources = PreparedOperationResources.resolve(policy, loader.loadClass("fixture.Operation"), emptySet())
                    val binding = OperationBinding("operation", OperationAdapter.CALLABLE, resources.implementationSha256, resources.resourceGeneration, mapOf("entryPoint" to "call()I"))
                    val document = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(policy), emptySet(), emptyMap())
                    val reviewed = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), binding)
                    val support = listOf(ReviewedHelperSupport(relay.roots[1].requested, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("reviewed".toByteArray()))))
                    return HarnessResources(relay, endpoint, loader, resources, reviewed, support)
                } catch (failure: Throwable) {
                    runCatching { loader.close() }.exceptionOrNull()?.let(failure::addSuppressed)
                    throw failure
                }
            } catch (failure: Throwable) {
                runCatching { endpoint.close() }.exceptionOrNull()?.let(failure::addSuppressed)
                throw failure
            }
        } catch (failure: Throwable) {
            runCatching { relay.close() }.exceptionOrNull()?.let(failure::addSuppressed)
            throw failure
        }
    }

    protected fun withRuntime(
        preparationTimeout: Duration = timeout,
        canonical: Boolean = false,
        retainOnExit: Boolean = false,
        sharedObservations: HelperSecurityObservation? = null,
        body: (RuntimeFixture) -> Unit,
    ) {
        val opened = openHarnessResources(sharedObservations)
        try {
            runInOpenedHarness(opened, preparationTimeout, canonical, retainOnExit, body)
        } finally {
            var closeFailure: Throwable? = null
            if (!skipFixtureResourceClose && !retainOnExit) {
                closeFailure = runCatching { opened.resources.close() }.exceptionOrNull()
            } else {
                runCatching { opened.resources.close() }
            }
            runCatching { opened.loader.close() }.exceptionOrNull()?.let { if (closeFailure == null) closeFailure = it else closeFailure.addSuppressed(it) }
            runCatching { opened.endpoint.close() }.exceptionOrNull()?.let { if (closeFailure == null) closeFailure = it else closeFailure.addSuppressed(it) }
            runCatching { opened.relay.close() }.exceptionOrNull()?.let { if (closeFailure == null) closeFailure = it else closeFailure.addSuppressed(it) }
            closeFailure?.let { throw it }
        }
    }

    private fun runInOpenedHarness(
        opened: HarnessResources,
        preparationTimeout: Duration,
        canonical: Boolean,
        retainOnExit: Boolean,
        body: (RuntimeFixture) -> Unit,
    ) {
        val existingManagers =
            Thread
                .getAllStackTraces()
                .keys
                .filter { it.name.startsWith("mazewall-manager-") }
                .toSet()
        val capturedManager = AtomicReference<Thread?>()
        val previousSeccompHook = onSeccompInstall
        onSeccompInstall = { thread ->
            if (thread.name.startsWith("mazewall-manager-")) {
                capturedManager.compareAndSet(null, thread)
            }
            previousSeccompHook(thread)
        }
        val owner = if (canonical) ManagedRuntimeAcquisitionOwner.create() else null
        val runtime = try {
            owner?.start(preparationTimeout, timeout)
                ?: ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), preparationTimeout, timeout)
        } finally {
            onSeccompInstall = previousSeccompHook
        }
        val managerThread =
            capturedManager.get()
                ?: Thread
                    .getAllStackTraces()
                    .keys
                    .singleOrNull { it.name.startsWith("mazewall-manager-") && it !in existingManagers }
                ?: error("Baseline manager thread was not started")
        val fixture = RuntimeFixture(opened.relay, opened.endpoint, opened.resources, opened.reviewed, opened.support, runtime, owner, managerThread)
        try {
            body(fixture)
        } finally {
            opened.relay.failReap.set(false)
            fixture.preparing?.let { thread ->
                thread.interrupt()
                thread.join(6000)
                check(!thread.isAlive)
            }
            if (!retainOnExit) {
                runtime.drain(timeout)
                runtime.drain(timeout)
            } else {
                runCatching { runtime.drain(timeout) }
                runCatching { runtime.drain(timeout) }
            }
            val manager = ManagedRuntimeWhiteBox.readField(runtime, "manager") as java.util.concurrent.ThreadPoolExecutor
            if (!manager.isTerminated) {
                manager.shutdownNow()
                manager.awaitTermination(timeout.toMillis(), TimeUnit.MILLISECONDS)
            }
            if (fixture.managerThread.isAlive) {
                fixture.managerThread.join(timeout.toMillis())
            }
        }
    }

    protected inner class RuntimeFixture(
        val relay: ConfinedHelperControlTest.RelayFixture,
        val endpoint: ConfinedHelperControlTest.RelayFixture.Endpoint,
        val resources: PreparedOperationResources,
        val reviewed: ReviewedOperationArtifact,
        val support: List<ReviewedHelperSupport>,
        val runtime: ManagedRuntime,
        val canonicalOwner: ManagedRuntimeAcquisitionOwner?,
        val managerThread: Thread,
    ) {
        val prepared = CompletableFuture<InProcessDomain>()
        var preparing: Thread? = null

        fun helperPhysicallyRetired(): Boolean = checkNotNull(canonicalOwner).status() is dev.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus.Complete

        fun prepare(reviewedSupport: List<ReviewedHelperSupport> = support) =
            runtime.prepareConfinedRead(
                reviewed,
                DomainLimits(1, 1),
                resources,
                endpoint.context,
                reviewedSupport,
                HelperSupportLifetime.NoWriters,
                observations(parent = true),
            )

        fun startPreparation() {
            preparing = Thread.ofPlatform().start {
                try {
                    prepared.complete(prepare())
                } catch (failure: Throwable) {
                    prepared.completeExceptionally(failure)
                }
            }
        }

        fun completeSetup(): InProcessDomain {
            val cap = ConfinedDeadline.mint(relay.native) { 5_000_000_000 }
            val setup = assertIs<Frame.Setup>(relay.helper.receiveFrame(cap).frame)
            assertEquals(1, installs.get(), "Only the baseline may precede Ready")
            relay.helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, setup.binding, setup.deadline))
            setup.manifest.capabilities.forEachIndexed { index, capability ->
                assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Offer, setup.binding, index, setup.deadline), relay.helper.receiveFrame(cap).frame)
                relay.helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Expected, setup.binding, index, setup.deadline))
                relay.helper.receiveDescriptor(cap).retireAfter { assertEquals(capability.identity, relay.observations.observeRoot(it.handle)) }
                relay.helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Received, setup.binding, index, setup.deadline))
            }
            assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Complete, setup.binding, 2, setup.deadline), relay.helper.receiveFrame(cap).frame)
            assertEquals(1, installs.get(), "Root COMPLETE is not readiness")
            relay.helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, setup.binding, setup.deadline))
            return prepared.get(3, TimeUnit.SECONDS).also { assertEquals(2, installs.get()) }
        }
    }

    protected fun completeLiveRelaySetup(fixture: RuntimeFixture) {
        val deadline = ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 }
        val helper = fixture.relay.helper
        val setup = assertIs<Frame.Setup>(helper.receiveFrame(deadline).frame)
        helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, setup.binding, setup.deadline))
        setup.manifest.capabilities.forEachIndexed { index, capability ->
            assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Offer, setup.binding, index, setup.deadline), helper.receiveFrame(deadline).frame)
            helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Expected, setup.binding, index, setup.deadline))
            helper.receiveDescriptor(deadline).retireAfter { assertEquals(capability.identity, fixture.relay.observations.observeRoot(it.handle)) }
            helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Received, setup.binding, index, setup.deadline))
        }
        assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Complete, setup.binding, 2, setup.deadline), helper.receiveFrame(deadline).frame)
        helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, setup.binding, setup.deadline))
    }

    internal fun runAsProbe(
        directory: Path,
        body: () -> Unit,
    ) {
        this.directory = directory
        nativeBoundary()
        try {
            body()
        } finally {
            resetNative()
        }
    }
}
