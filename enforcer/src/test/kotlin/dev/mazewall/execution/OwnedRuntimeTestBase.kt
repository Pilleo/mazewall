package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.OperationAdapter
import dev.mazewall.enforcer.api.OperationBinding
import dev.mazewall.enforcer.api.OperationPolicyDocument
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.ReviewedOperationArtifact
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.api.TrustedPolicyReview
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

abstract class OwnedRuntimeTestBase {
    @TempDir
    lateinit var directDirectory: Path

    protected val timeout: Duration = Duration.ofSeconds(5)
    internal lateinit var engine: MockNativeEngine

    @BeforeEach
    fun prepareNative() {
        engine = MockNativeEngine().apply {
            process.onPrctl = { command -> LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L) }
        }
        LinuxNative.setEngine(engine)
        Platform.setProvider(
            object : PlatformProvider by RealPlatformProvider {
                override fun getOsName(): String = "Linux"

                override fun hasKernelSeccompSupport(): Boolean = true

                override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1L)

                override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(8)

                override fun probeSeccompTsync(): Boolean = true

                override fun probeSeccompUserNotif(): Boolean = true

                override fun probeCetSupported(): Boolean = false
            },
        )
    }

    @AfterEach
    fun resetNative() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }

    protected fun open(): ManagedRuntime = ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), timeout, timeout)

    protected fun policy(): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = WorkerPolicyBuilder.denyList().block(Syscall.CONNECT).build()

    protected fun compileDirectWorkerJar(directory: Path): Path {
        val source = Files.writeString(
            directory.resolve("DirectWorker.java"),
            "package fixture; public class DirectWorker { public int call() { return 7; } }",
        )
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", directory.toString(), source.toString()) == 0)
        val jar = directory.resolve("worker.jar")
        JarOutputStream(Files.newOutputStream(jar)).use {
            it.putNextEntry(JarEntry("fixture/DirectWorker.class"))
            it.write(Files.readAllBytes(directory.resolve("fixture/DirectWorker.class")))
            it.closeEntry()
        }
        return jar
    }

    protected fun buildReviewedDirectWorker(
        workerPolicy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
        operation: PreparedOperationResources,
    ): ReviewedOperationArtifact {
        val binding = OperationBinding(
            "direct",
            OperationAdapter.CALLABLE,
            operation.implementationSha256,
            operation.resourceGeneration,
            mapOf("entryPoint" to "call()I"),
        )
        val document = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(workerPolicy), emptySet(), emptyMap())
        return ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), binding)
    }

    internal fun createCountingForeignNativeEngine(
        real: NativeEngine,
        foreignCalls: AtomicInteger,
    ): NativeEngine =
        object : NativeEngine by real {
            override val raw = object : RawSyscallOperations by real.raw {
                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    if (isContainmentInstallSyscall(nr)) {
                        return LinuxNative.SyscallResult.Error(1, -1L)
                    }
                    return real.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                }

                override fun syscall4(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    if (isContainmentInstallSyscall(nr)) {
                        return LinuxNative.SyscallResult.Error(1, -1L)
                    }
                    return real.raw.syscall4(nr, a1, a2, a3, a4)
                }
            }

            override val fileSystem = object : NativeFileSystem by real.fileSystem {
                override fun open(
                    path: ManagedSegment,
                    flags: OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return real.fileSystem.open(path, flags)
                }

                override fun open(
                    path: ManagedSegment,
                    flags: OpenFlags,
                    mode: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return real.fileSystem.open(path, flags, mode)
                }

                override fun openat(
                    dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    path: ManagedSegment,
                    flags: OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return real.fileSystem.openat(dirfd, path, flags)
                }

                override fun openat(
                    dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    path: ManagedSegment,
                    flags: OpenFlags,
                    mode: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return real.fileSystem.openat(dirfd, path, flags, mode)
                }

                override fun openat2(
                    dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    path: ManagedSegment,
                    how: ManagedSegment,
                    size: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return real.fileSystem.openat2(dirfd, path, how, size)
                }

                override fun mmap(
                    addr: Long,
                    length: Long,
                    prot: MmapProt,
                    flags: MmapFlags,
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    offset: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return real.fileSystem.mmap(addr, length, prot, flags, fd, offset)
                }

                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return real.fileSystem.close(fd)
                }
            }

            override val process = object : NativeProcess by real.process {
                override fun prctl(command: PrctlCommand): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    foreignCalls.incrementAndGet()
                    return LinuxNative.SyscallResult.Error(1, -1L)
                }
            }
        }

    internal class DirectClaimHooks {
        val closes: MutableList<Any> = Collections.synchronizedList(mutableListOf())
        val beforeClose = AtomicReference<(Any) -> Unit>()
        val afterClose = AtomicReference<(Any) -> Unit>()
        val activeRuntime = AtomicReference<ManagedRuntime>()
        val typedGap = AtomicBoolean()
        val gapReached = AtomicBoolean()
        val gapFailure = AtomicReference<Throwable?>()
        val nestedCreates = AtomicInteger()
        val swapOnCreate = AtomicBoolean()
        val swapped = AtomicBoolean()
    }

    internal fun installDirectClaimNativeBoundary(
        real: NativeEngine,
        capability: KernelCapability<Int>,
        foreign: NativeEngine,
        hooks: DirectClaimHooks,
        onGapSwap: (DirectClaimHooks, NativeEngine) -> Unit,
    ) {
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
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR && hooks.typedGap.get()) {
                    hooks.nestedCreates.incrementAndGet()
                    return LinuxNative.SyscallResult.Error(1, -1L)
                }
                val result = if (isContainmentInstallSyscall(nr)) {
                    LinuxNative.SyscallResult.Success(0L)
                } else {
                    real.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR && hooks.swapOnCreate.compareAndSet(true, false)) {
                    onGapSwap(hooks, foreign)
                }
                return result
            }

            override fun syscall4(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
            ) = syscall(nr, a1, a2, a3, a4, NativeArg.LongArg(0), NativeArg.LongArg(0))
        }
        LinuxNative.setEngine(
            object : NativeEngine by real {
                override val raw = raw
                override val process = object : NativeProcess by real.process {
                    override fun prctl(command: PrctlCommand) =
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(
                            if (command is PrctlCommand.GetSeccomp) 2L else 0L,
                        )
                }
                override val fileSystem = object : NativeFileSystem by real.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        hooks.beforeClose.get()?.invoke(fd)
                        hooks.closes.add(fd)
                        val result = real.fileSystem.close(fd)
                        hooks.afterClose.get()?.invoke(fd)
                        return result
                    }
                }
            },
        )
        Platform.setProvider(
            object : PlatformProvider by RealPlatformProvider {
                override fun getOsName() = "Linux"

                override fun hasKernelSeccompSupport() = true

                override fun checkSeccompSanity() = LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(22, -1L)

                override fun getLandlockCapability() = capability

                override fun probeSeccompTsync() = true

                override fun probeSeccompUserNotif() = true

                override fun probeCetSupported() = false
            },
        )
    }

    protected fun isContainmentInstallSyscall(nr: Long): Boolean =
        nr == Arch.current().seccompSyscallNumber.toLong() ||
            nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_RESTRICT_SELF_NR
}
