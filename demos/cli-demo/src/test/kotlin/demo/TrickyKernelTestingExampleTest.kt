@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.testing.api.BarrierTimeoutException
import dev.mazewall.testing.api.FaultNotTriggeredException
import dev.mazewall.testing.api.IoBoundarySpec
import dev.mazewall.testing.api.KernelFaultErrno
import dev.mazewall.testing.api.MazewallAssertionError
import dev.mazewall.testing.api.NonBlockingSpec
import dev.mazewall.testing.api.OnUnsupportedPlatform
import dev.mazewall.testing.api.ProfilerAssertionError
import dev.mazewall.testing.api.SbobAssertionError
import dev.mazewall.testing.api.SbobEscapeAssertionError
import dev.mazewall.testing.api.SyscallFault
import dev.mazewall.testing.api.SyscallMatchers
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TrickyKernelTestingExampleTest {
    @Test
    fun `fault matchers, allowlist, DB socket cap, and mmap flags construct without installing seccomp`() {
        val fileMatcher = SyscallMatchers.fileWriteFromStack("demo.TempWriter", "writeAndSync")
        val openMatcher = SyscallMatchers.openFromStack("demo.TempWriter")
        val fault =
            SyscallFault
                .builder()
                .matcher(fileMatcher)
                .errno(KernelFaultErrno.ENOSPC)
                .skipOccurrences(1)
                .maxInjections(2)
                .requireMatched(true)
                .includeUnboundThreads(true)
                .ignoreJvmAndClasspathReads(true)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build()
        assertEquals(KernelFaultErrno.ENOSPC.errno, fault.errno)
        assertEquals("ENOSPC", fault.errnoName)
        assertEquals(1, fault.skipOccurrences)
        assertEquals(2, fault.maxInjections)
        assertFalse(fault.onlyWithinScopeTasks)
        assertTrue(fault.ignoreJvmAndClasspathReads)

        val openFault = SyscallFault.create(matcher = openMatcher, errno = KernelFaultErrno.EMFILE)
        assertEquals(KernelFaultErrno.EMFILE.errno, openFault.errno)
        assertEquals("EMFILE", openFault.errnoName)

        val nbSpec =
            NonBlockingSpec
                .builder()
                .scopeName("tricky-nb")
                .includeUnboundMatchingThreads(true)
                .allowBlockingCallsInside(String::class.java, "toString")
                .allowBlockingCallsInside("demo.LegacyConfigReader", "readDiskConfig")
                .build()
        assertTrue(nbSpec.includeUnboundMatchingThreads)
        assertEquals(2, nbSpec.allowedBlockingCalls.size)

        val defaultIoSpec =
            IoBoundarySpec
                .builder()
                .scopeName("tricky-io-default")
                .maxActiveDbSockets(2)
                .build()
        assertEquals(2, defaultIoSpec.maxActiveDbSockets)
        assertFalse(defaultIoSpec.allowFileBackedMmap)

        val mmapAllowedSpec =
            IoBoundarySpec
                .builder()
                .scopeName("tricky-io-mmap")
                .allowFileBackedMmap(true)
                .build()
        assertTrue(mmapAllowedSpec.allowFileBackedMmap)
    }

    @Test
    fun `ProfilerAssertionError hierarchy supports exhaustive when across all five subclasses`() {
        assertEquals("sbob", classifyProfilerError(SbobAssertionError("sbob-failure")))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(SbobAssertionError::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(SbobEscapeAssertionError::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(MazewallAssertionError::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(BarrierTimeoutException::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(FaultNotTriggeredException::class.java))
    }

    private fun classifyProfilerError(error: ProfilerAssertionError): String =
        when (error) {
            is SbobAssertionError -> "sbob"
            is SbobEscapeAssertionError -> "sbob-escape"
            is MazewallAssertionError -> "mazewall"
            is BarrierTimeoutException -> "barrier-timeout"
            is FaultNotTriggeredException -> "fault-not-triggered"
        }
}
