package dev.mazewall.ffi.memory

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.testing.withNativeEngine
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import kotlin.test.assertContentEquals

class TraceeMemoryReaderTest {
    @Test
    fun `captured reader retains selected adapters after ambient engine replacement`() {
        var memoryCalls = 0
        var linkCalls = 0
        val memory = object : MockNativeMemory() {
            override fun processVmReadv(
                pid: Pid,
                localIov: ManagedSegment,
                liovcnt: Long,
                remoteIov: ManagedSegment,
                riovcnt: Long,
                flags: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                memoryCalls++
                assertEquals(42, pid.value)
                assertEquals(1L, liovcnt)
                assertEquals(1L, riovcnt)
                assertEquals(0L, flags)
                val local = IovecSegment.of(localIov)
                val remote = IovecSegment.of(remoteIov)
                assertEquals(8L, local.getIovLen())
                assertEquals(8L, remote.getIovLen())
                assertEquals(0x1234L, remote.getIovBase().address())
                val destination = local.getIovBase().reinterpret(8L)
                MemorySegment.copy(byteArrayOf(0x41, 0x00, 0x7f), 0, destination, ValueLayout.JAVA_BYTE, 0, 3)
                return LinuxNative.SyscallResult.Success(3L)
            }
        }
        val fileSystem = object : MockNativeFileSystem() {
            override fun readlink(
                path: ManagedSegment,
                buf: ManagedSegment,
                bufsiz: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                linkCalls++
                assertEquals("/proc/42/fd/3", path.unwrap.getString(0))
                assertEquals(4097L, bufsiz)
                val bytes = "/selected".toByteArray()
                MemorySegment.copy(bytes, 0, buf.unwrap, ValueLayout.JAVA_BYTE, 0, bytes.size)
                return LinuxNative.SyscallResult.Success(bytes.size.toLong())
            }
        }
        val selected = MockNativeEngine(memory = memory, fileSystem = fileSystem)
        val ambient = MockNativeEngine()
        val reader = TraceeMemoryReader.captured(selected)
        val bytes = withNativeEngine(ambient) {
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val result = reader.readBytes(Tid(42), 0x1234L, 8)
                    assertEquals("/selected", reader.resolveLink(Tid(42), "fd/3"))
                    result
                }
            }
        }
        assertContentEquals(byteArrayOf(0x41, 0x00, 0x7f), bytes)
        assertEquals(1, memoryCalls)
        assertEquals(1, linkCalls)
    }

    @Test
    fun `resolveLink delegates to resolveLinkResult for truncation deleted paths and pseudo targets`() {
        var nextBytes: ByteArray = ByteArray(4097) { 'a'.code.toByte() }
        val fileSystem = object : MockNativeFileSystem() {
            override fun readlink(
                path: ManagedSegment,
                buf: ManagedSegment,
                bufsiz: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertEquals(4097L, bufsiz)
                MemorySegment.copy(nextBytes, 0, buf.unwrap, ValueLayout.JAVA_BYTE, 0, nextBytes.size)
                return LinuxNative.SyscallResult.Success(nextBytes.size.toLong())
            }
        }
        val reader = TraceeMemoryReader.captured(MockNativeEngine(fileSystem = fileSystem))
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                // 4097-byte readlink result indicates truncation -> must return null instead of silent 4096 truncation.
                assertEquals(null, reader.resolveLink(Tid(7), "fd/4"))
                nextBytes = "/tmp/gone (deleted)".toByteArray()
                assertEquals("/tmp/gone", reader.resolveLink(Tid(7), "fd/4"))
                nextBytes = "pipe:[123]".toByteArray()
                assertEquals("pipe:[123]", reader.resolveLink(Tid(7), "fd/4"))
            }
        }
    }

    @Test
    fun `repeated EINTR exhausts a finite process memory read budget`() {
        var attempts = 0
        val memory = object : MockNativeMemory() {
            override fun processVmReadv(
                pid: dev.mazewall.platform.lifecycle.Pid,
                localIov: ManagedSegment,
                liovcnt: Long,
                remoteIov: ManagedSegment,
                riovcnt: Long,
                flags: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                attempts++
                return LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EINTR, -1L)
            }
        }

        withNativeEngine(MockNativeEngine(memory = memory)) {
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    val failure = assertThrows(TraceeMemoryReader.ReadRetryExhaustedException::class.java) {
                        TraceeMemoryReader.real().readBytes(Tid(42), 0x1000L, 8)
                    }
                    assertEquals(failure.attempts, attempts)
                    assertEquals(dev.mazewall.ffi.NativeConstants.EINTR, failure.errno)
                }
            }
        }

        assertEquals(8, attempts)
    }

    @Test
    fun `read succeeds when EINTR is followed by a successful attempt`() {
        var attempts = 0
        val memory = object : MockNativeMemory() {
            override fun processVmReadv(
                pid: dev.mazewall.platform.lifecycle.Pid,
                localIov: ManagedSegment,
                liovcnt: Long,
                remoteIov: ManagedSegment,
                riovcnt: Long,
                flags: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (++attempts == 1) {
                    LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.EINTR, -1L)
                } else {
                    LinuxNative.SyscallResult.Success(3L)
                }
        }

        withNativeEngine(MockNativeEngine(memory = memory)) {
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    assertContentEquals(ByteArray(3), TraceeMemoryReader.real().readBytes(Tid(42), 0x1000L, 8))
                }
            }
        }
        assertEquals(2, attempts)
    }

    @Test
    fun `pre-interrupted read fails before entering native code and preserves interruption`() {
        var attempts = 0
        val memory = object : MockNativeMemory() {
            override fun processVmReadv(
                pid: dev.mazewall.platform.lifecycle.Pid,
                localIov: ManagedSegment,
                liovcnt: Long,
                remoteIov: ManagedSegment,
                riovcnt: Long,
                flags: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                attempts++
                return LinuxNative.SyscallResult.Success(1L)
            }
        }

        try {
            Thread.currentThread().interrupt()
            withNativeEngine(MockNativeEngine(memory = memory)) {
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        assertThrows(TraceeMemoryReader.ReadInterruptedException::class.java) {
                            TraceeMemoryReader.real().readBytes(Tid(42), 0x1000L, 8)
                        }
                    }
                }
            }
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals(0, attempts)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `resolveLinkResult classifies path deleted pseudo truncated and unreadable targets`() {
        var nextBytes: ByteArray? = "/tmp/live.txt".toByteArray()
        var returnCountOverride: Long? = null
        val fileSystem =
            object : MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    assertEquals(4097L, bufsiz)
                    val overrideCount = returnCountOverride
                    if (overrideCount != null) {
                        return LinuxNative.SyscallResult.Success(overrideCount)
                    }
                    val bytes = nextBytes ?: return LinuxNative.SyscallResult.Error(dev.mazewall.ffi.NativeConstants.ENOENT, -1L)
                    MemorySegment.copy(bytes, 0, buf.unwrap, ValueLayout.JAVA_BYTE, 0, bytes.size)
                    return LinuxNative.SyscallResult.Success(bytes.size.toLong())
                }
            }
        val reader = TraceeMemoryReader.captured(MockNativeEngine(fileSystem = fileSystem))
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertEquals(
                    TraceeMemoryReader.LinkTarget.PathTarget("/tmp/live.txt", deleted = false),
                    reader.resolveLinkResult(Tid(7), "fd/3"),
                )
                nextBytes = "/tmp/gone.txt (deleted)".toByteArray()
                assertEquals(
                    TraceeMemoryReader.LinkTarget.PathTarget("/tmp/gone.txt", deleted = true),
                    reader.resolveLinkResult(Tid(7), "fd/3"),
                )
                nextBytes = "pipe:[12345]".toByteArray()
                assertEquals(
                    TraceeMemoryReader.LinkTarget.PseudoTarget("pipe:[12345]"),
                    reader.resolveLinkResult(Tid(7), "fd/3"),
                )
                nextBytes = null
                assertEquals(
                    TraceeMemoryReader.LinkTarget.Unreadable,
                    reader.resolveLinkResult(Tid(7), "fd/3"),
                )
                returnCountOverride = 4097L
                assertEquals(
                    TraceeMemoryReader.LinkTarget.Truncated,
                    reader.resolveLinkResult(Tid(7), "fd/3"),
                )
            }
        }
    }
}
