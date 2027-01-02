@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.FaultInjectionResult
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.KernelFaultErrno
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.PathOpenSyscallMatcher
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.StackAwareSyscallMatcher
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchContext
import dev.mazewall.kernelhound.api.SyscallMatchers
import dev.mazewall.platform.NetworkEndpoint
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// @ref: docs/architecture/proposal-testing-profiler.md

class SyscallFaultSpecTest {
    @Test
    fun `KernelFaultErrno matches Linux UAPI numbers and round-trips via fromErrno`() {
        val expected =
            mapOf(
                KernelFaultErrno.EIO to 5,
                KernelFaultErrno.EAGAIN to 11,
                KernelFaultErrno.EACCES to 13,
                KernelFaultErrno.EBUSY to 16,
                KernelFaultErrno.EMFILE to 24,
                KernelFaultErrno.ENOSPC to 28,
                KernelFaultErrno.EPIPE to 32,
                KernelFaultErrno.ECONNRESET to 104,
                KernelFaultErrno.ETIMEDOUT to 110,
                KernelFaultErrno.ECONNREFUSED to 111,
            )
        assertEquals(expected.size, KernelFaultErrno.entries.size)
        for ((entry, code) in expected) {
            assertEquals(code, entry.errno)
            assertEquals(entry, KernelFaultErrno.fromErrno(code))
        }
        assertNull(KernelFaultErrno.fromErrno(0))
        assertNull(KernelFaultErrno.fromErrno(38))
        assertNull(KernelFaultErrno.fromErrno(4095))
    }

    @Test
    fun `SyscallFault builder enforces validation and exposes defaults and create helper`() {
        val matcher = SyscallMatchers.socketWriteToPort(5432)

        assertThrows(IllegalStateException::class.java) {
            SyscallFault.builder().errno(KernelFaultErrno.ECONNRESET).build()
        }
        assertThrows(IllegalStateException::class.java) {
            SyscallFault.builder().matcher(matcher).build()
        }
        assertThrows(IllegalArgumentException::class.java) {
            SyscallFault.builder().rawPositiveErrno(0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SyscallFault.builder().rawPositiveErrno(-1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SyscallFault.builder().rawPositiveErrno(4096)
        }
        val enosysError =
            assertThrows(IllegalArgumentException::class.java) {
                SyscallFault.builder().rawPositiveErrno(38)
            }
        assertTrue(enosysError.message!!.contains("ENOSYS"))
        assertThrows(IllegalArgumentException::class.java) {
            SyscallFault.builder().skipOccurrences(-1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SyscallFault.builder().maxInjections(0)
        }

        val built =
            SyscallFault
                .builder()
                .matcher(matcher)
                .rawPositiveErrno(122)
                .skipOccurrences(2)
                .maxInjections(3)
                .requireMatched(false)
                .includeUnboundThreads(true)
                .ignoreJvmAndClasspathReads(false)
                .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                .build()
        assertEquals(matcher, built.matcher)
        assertEquals(122, built.errno)
        assertEquals("ERRNO_122", built.errnoName)
        assertEquals(2, built.skipOccurrences)
        assertEquals(3, built.maxInjections)
        assertFalse(built.requireMatched)
        assertFalse(built.onlyWithinScopeTasks)
        assertFalse(built.ignoreJvmAndClasspathReads)
        assertEquals(OnUnsupportedPlatform.FAIL_ALWAYS, built.onUnsupportedPlatform)

        val knownRaw =
            SyscallFault
                .builder()
                .matcher(matcher)
                .rawPositiveErrno(104)
                .build()
        assertEquals("ECONNRESET", knownRaw.errnoName)
        assertTrue(knownRaw.onlyWithinScopeTasks)
        assertTrue(knownRaw.requireMatched)
        assertTrue(knownRaw.ignoreJvmAndClasspathReads)
        assertEquals(0, knownRaw.skipOccurrences)
        assertEquals(1, knownRaw.maxInjections)
        assertEquals(OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX, knownRaw.onUnsupportedPlatform)

        val created =
            SyscallFault
                .builder()
                .matcher(matcher)
                .errno(KernelFaultErrno.ENOSPC)
                .build()
        assertEquals(28, created.errno)
        assertEquals("ENOSPC", created.errnoName)
        assertTrue(created.onlyWithinScopeTasks)
    }

    @Test
    fun `FaultInjectionResult copies arrivals defensively, supports destructuring, and checks equality`() {
        val arrival =
            FaultInjectionArrival(
                injectionIndex = 1,
                elapsedMillis = 12L,
                tid = 42,
                threadName = "worker-1",
                isVirtualThread = true,
                syscallName = "write",
                errno = 28,
                errnoName = "ENOSPC",
                target = "path=/tmp/data.bin",
                matchedFrame = "com.example.Writer.flush",
            )
        val sameArrival =
            FaultInjectionArrival(
                injectionIndex = 1,
                elapsedMillis = 12L,
                tid = 42,
                threadName = "worker-1",
                isVirtualThread = true,
                syscallName = "write",
                errno = 28,
                errnoName = "ENOSPC",
                target = "path=/tmp/data.bin",
                matchedFrame = "com.example.Writer.flush",
            )
        assertEquals(arrival, sameArrival)
        assertEquals(arrival.hashCode(), sameArrival.hashCode())
        val arrivalText = arrival.toString()
        assertTrue(arrivalText.all { it.code in 0x20..0x7E })
        assertTrue(arrivalText.contains("FaultInjectionArrival(#1"))
        assertTrue(arrivalText.contains("ENOSPC(28)"))
        assertTrue(arrivalText.contains("[virtual]"))

        val mutable = mutableListOf(arrival)
        val result = FaultInjectionResult(value = "ok", injected = mutable, skippedOccurrences = 1, staleDrops = 2)
        mutable.clear()
        assertEquals(listOf(arrival), result.injected)
        assertThrows(UnsupportedOperationException::class.java) {
            (result.injected as MutableList<*>).clear()
        }

        val (value, injected) = result
        assertEquals("ok", value)
        assertEquals(listOf(arrival), injected)
        val sameResult = FaultInjectionResult(value = "ok", injected = listOf(sameArrival), skippedOccurrences = 1, staleDrops = 2)
        assertEquals(result, sameResult)
        assertEquals(result.hashCode(), sameResult.hashCode())
        assertTrue(result.toString().contains("FaultInjectionResult("))
    }

    @Test
    fun `FaultNotTriggeredException is covered in exhaustive ProfilerAssertionError when`() {
        val ex = FaultNotTriggeredException(skippedOccurrences = 3, staleDrops = 1, message = "fault never fired")
        assertEquals(3, ex.skippedOccurrences)
        assertEquals(1, ex.staleDrops)
        assertEquals("fault never fired", ex.message)

        val label = classifyAssertion(ex)
        assertEquals("fault", label)
    }

    @Test
    fun `fileWriteFromStack matches regular file writes and path writes while rejecting sockets and reads`() {
        val matcher = SyscallMatchers.fileWriteFromStack("com.example.Storage", "persist")
        assertTrue(matcher is PathOpenSyscallMatcher)
        assertTrue(matcher is StackAwareSyscallMatcher)
        val stackAware = matcher as StackAwareSyscallMatcher
        assertEquals("fileWriteFromStack(classPrefix=\"com.example.Storage\", method=\"persist\")", stackAware.describeForDiagnostics())

        val matchingStack = listOf(StackTraceElement("com.example.StorageImpl", "persist", "StorageImpl.kt", 17))
        val otherStack = listOf(StackTraceElement("com.other.Helper", "persist", "Helper.kt", 9))

        for (kind in listOf(FdKind.REGULAR_FILE_APP, FdKind.REGULAR_FILE_TEMP, FdKind.REGULAR_FILE_CLASSPATH, FdKind.REGULAR_FILE_ETC_RESOLVER)) {
            val fileMeta = ObservedFdMetadata(7, kind, false, "/tmp/test.dat", null, 0L, 1L, 2L)
            assertTrue(matcher.matches(context("write", isWriteLike = true, fdMetadata = fileMeta, stack = matchingStack)))
        }
        assertTrue(matcher.matches(context("openat", isWriteLike = true, pathOperand = "/tmp/out.bin", stack = matchingStack)))
        assertFalse(matcher.matches(context("read", isWriteLike = false, pathOperand = "/tmp/out.bin", stack = matchingStack)))
        assertFalse(matcher.matches(context("write", isWriteLike = true, fdMetadata = null, pathOperand = null, stack = matchingStack)))
        assertFalse(matcher.matches(context("write", isWriteLike = true, pathOperand = "/tmp/out.bin", stack = otherStack)))

        for (rejected in listOf(FdKind.DB_SOCKET, FdKind.EXTERNAL_NETWORK_SOCKET, FdKind.DNS_SOCKET, FdKind.EVENT_LOOP_SELECTOR, FdKind.OTHER)) {
            val meta = ObservedFdMetadata(9, rejected, false, null, NetworkEndpoint("127.0.0.1", 5432), 1L, 1L, 9L)
            assertFalse(matcher.matches(context("write", isWriteLike = true, fdMetadata = meta, pathOperand = "/tmp/fake", stack = matchingStack)))
        }

        assertNotNull(stackAware.findMatchingFrame(matchingStack))
        assertNull(stackAware.findMatchingFrame(otherStack))
        assertThrows(IllegalArgumentException::class.java) { SyscallMatchers.fileWriteFromStack("   ") }
        assertThrows(IllegalArgumentException::class.java) { SyscallMatchers.fileWriteFromStack("com.example", "  ") }
    }

    @Test
    fun `openFromStack matches open-like syscalls and socket while rejecting non-open syscalls`() {
        val matcher = SyscallMatchers.openFromStack("com.example.Client")
        assertTrue(matcher is PathOpenSyscallMatcher)
        assertTrue(matcher is StackAwareSyscallMatcher)
        val stackAware = matcher as StackAwareSyscallMatcher
        assertEquals("openFromStack(classPrefix=\"com.example.Client\")", stackAware.describeForDiagnostics())

        val matchingStack = listOf(StackTraceElement("com.example.ClientPool", "acquire", "ClientPool.kt", 41))
        val otherStack = listOf(StackTraceElement("com.other.ClientPool", "acquire", "ClientPool.kt", 41))

        for (syscall in listOf("open", "openat", "openat2", "creat", "socket")) {
            assertTrue(matcher.matches(context(syscall, isWriteLike = false, pathOperand = "/tmp/a", stack = matchingStack)))
            assertFalse(matcher.matches(context(syscall, isWriteLike = false, pathOperand = "/tmp/a", stack = otherStack)))
        }
        for (syscall in listOf("read", "write", "sendto", "statx", "close", "fsync")) {
            assertFalse(matcher.matches(context(syscall, isWriteLike = true, pathOperand = "/tmp/a", stack = matchingStack)))
        }

        assertThrows(IllegalArgumentException::class.java) { SyscallMatchers.openFromStack("") }
        assertThrows(IllegalArgumentException::class.java) { SyscallMatchers.openFromStack("com.example.Client", "") }
    }

    private fun classifyAssertion(error: ProfilerAssertionError): String =
        when (error) {
            is MazewallAssertionError -> "mazewall"
            is BarrierTimeoutException -> "barrier"
            is SbobAssertionError -> "sbob"
            is FaultNotTriggeredException -> "fault"
        }

    private fun context(
        syscallName: String,
        isWriteLike: Boolean,
        fdMetadata: ObservedFdMetadata? = null,
        pathOperand: String? = null,
        stack: List<StackTraceElement>,
    ): SyscallMatchContext =
        SyscallMatchContext(
            syscallName = syscallName,
            isWriteLike = isWriteLike,
            fdMetadata = fdMetadata,
            pathOperand = pathOperand,
            payloadPreview = "",
            looksLikeTlsAppData = false,
            stackProvider = { stack },
        )
}
