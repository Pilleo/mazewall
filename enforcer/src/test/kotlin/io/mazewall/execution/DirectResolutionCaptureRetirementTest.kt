package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.internal.execution.DirectResolutionCapture
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.OpenFlags
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Isolated
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

@Isolated
class DirectResolutionCaptureRetirementTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `caller owner captures real explicit strict and automatic resources and retires once`() {
        val file = Files.writeString(directory.resolve("input"), "content")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(file).build()
        val owner = DirectResolutionCapture.create()
        owner.capture(policy.definition, setOf(file))
        assertEquals(DirectResolutionCapture.Retirement.Complete(null), owner.retireWithResult())
        assertEquals(DirectResolutionCapture.Retirement.Complete(null), owner.retireWithResult())
    }

    @Test
    fun `close during real in-flight open waits for resolver physical exit`() {
        val previous = LinuxNative.snapshot().engineIdentity as NativeEngine
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val calls = AtomicInteger()
        val native = object : NativeEngine by previous {
            override val fileSystem = object : NativeFileSystem by previous.fileSystem {
                override fun open(
                    path: ManagedSegment,
                    flags: OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val result = previous.fileSystem.open(path, flags)
                    if (calls.incrementAndGet() == 1) {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                    }
                    return result
                }
            }
        }
        val file = Files.writeString(directory.resolve("inflight"), "content")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(file).build()
        val error = AtomicReference<Throwable?>()
        LinuxNative.setEngine(native)
        val owner = DirectResolutionCapture.create()
        val worker = Thread.ofPlatform().start {
            try {
                owner.capture(policy.definition, setOf(file))
            } catch (failure: Throwable) {
                error.set(failure)
            }
        }
        try {
            check(entered.await(5, TimeUnit.SECONDS))
            assertEquals(DirectResolutionCapture.Retirement.Pending(null), owner.retireWithResult())
            release.countDown()
            worker.join(5000)
            check(!worker.isAlive)
            assertNull(error.get())
            assertEquals(DirectResolutionCapture.Retirement.Complete(null), owner.retireWithResult())
        } finally {
            release.countDown()
            worker.join(5000)
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `unknown dispatched close never replays after real descriptor reuse`() {
        val previous = LinuxNative.snapshot().engineIdentity as NativeEngine
        val attempts = AtomicInteger()
        val attemptsPerFd = java.util.IdentityHashMap<Any, Int>()
        val fault = IllegalStateException("actual close returned unknown")
        val replacement = AtomicReference<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?>()
        val native = object : NativeEngine by previous {
            override val fileSystem = object : NativeFileSystem by previous.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    attemptsPerFd[fd] = (attemptsPerFd[fd] ?: 0) + 1
                    if (attempts.incrementAndGet() == 1) {
                        previous.fileSystem.close(fd).getOrThrow("actual close")
                        val next = previous.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0).getFdOrThrow("replacement", FileDescriptorRole.UnixSocket)
                        assertEquals(fd.value, next.value)
                        replacement.set(next)
                        throw fault
                    }
                    return previous.fileSystem.close(fd)
                }
            }
        }
        val file = Files.writeString(directory.resolve("unknown"), "content")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(file).build()
        LinuxNative.setEngine(native)
        try {
            val owner = DirectResolutionCapture.create()
            owner.capture(policy.definition, setOf(file))
            assertSame(fault, (owner.retireWithResult() as DirectResolutionCapture.Retirement.Unknown).history)
            val totalAfterFirst = attempts.get()
            assertSame(fault, (owner.retireWithResult() as DirectResolutionCapture.Retirement.Unknown).history)
            assertTrue(totalAfterFirst >= 2, "independent sibling slots must still close")
            assertEquals(totalAfterFirst, attempts.get())
            assertTrue(attemptsPerFd.values.all { it == 1 })
            assertTrue(checkNotNull(replacement.get()).isLiveForIo())
        } finally {
            replacement.get()?.close(previous.fileSystem)
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `settled rollback retains original strict validation failure`() {
        val allowed = Files.writeString(directory.resolve("allowed"), "ok")
        val forbidden = Files.writeString(directory.resolve("forbidden"), "no")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(allowed).build()
        val owner = DirectResolutionCapture.create()
        val original = assertFailsWith<IllegalArgumentException> { owner.capture(policy.definition, setOf(forbidden)) }
        assertSame(original, (owner.retireWithResult() as DirectResolutionCapture.Retirement.Complete).history)
        assertSame(original, (owner.retireWithResult() as DirectResolutionCapture.Retirement.Complete).history)
    }

    @Test
    fun `fatal dispatched close is rethrown and retained without replay`() {
        val previous = LinuxNative.snapshot().engineIdentity as NativeEngine
        val attempts = AtomicInteger()
        val attemptsPerFd = java.util.IdentityHashMap<Any, Int>()
        val fatal = AssertionError("fatal close result")
        val native = object : NativeEngine by previous {
            override val fileSystem = object : NativeFileSystem by previous.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    attemptsPerFd[fd] = (attemptsPerFd[fd] ?: 0) + 1
                    if (attempts.incrementAndGet() == 1) {
                        previous.fileSystem.close(fd).getOrThrow("actual close")
                        throw fatal
                    }
                    return previous.fileSystem.close(fd)
                }
            }
        }
        val file = Files.writeString(directory.resolve("fatal"), "content")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(file).build()
        LinuxNative.setEngine(native)
        try {
            val owner = DirectResolutionCapture.create()
            owner.capture(policy.definition, setOf(file))
            assertSame(fatal, assertFailsWith<AssertionError> { owner.retireWithResult() })
            val totalAfterFirst = attempts.get()
            assertSame(fatal, (owner.retireWithResult() as DirectResolutionCapture.Retirement.Unknown).history)
            assertTrue(totalAfterFirst >= 2, "independent sibling slots must still close")
            assertEquals(totalAfterFirst, attempts.get())
            assertTrue(attemptsPerFd.values.all { it == 1 })
        } finally {
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `concurrent retirement stays pending while the original close is in flight`() {
        val previous = LinuxNative.snapshot().engineIdentity as NativeEngine
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val calls = AtomicInteger()
        val native = object : NativeEngine by previous {
            override val fileSystem = object : NativeFileSystem by previous.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (calls.incrementAndGet() == 1) {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                    }
                    return previous.fileSystem.close(fd)
                }
            }
        }
        val file = Files.writeString(directory.resolve("concurrent"), "content")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(file).build()
        LinuxNative.setEngine(native)
        val owner = DirectResolutionCapture.create()
        val result = AtomicReference<DirectResolutionCapture.Retirement?>()
        var worker: Thread? = null
        try {
            owner.capture(policy.definition, setOf(file))
            worker = Thread.ofPlatform().start { result.set(owner.retireWithResult()) }
            check(entered.await(5, TimeUnit.SECONDS))
            assertEquals(DirectResolutionCapture.Retirement.Pending(null), owner.retireWithResult())
            assertEquals(1, calls.get())
            release.countDown()
            worker.join(5000)
            check(!worker.isAlive)
            assertEquals(DirectResolutionCapture.Retirement.Complete(null), result.get())
        } finally {
            release.countDown()
            worker?.join(5000)
            LinuxNative.setEngine(previous)
        }
    }
}
