@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.BridgeAssertionError
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.sbob.api.SbobEscapeAssertionError
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TrickyKernelTestingExampleTest {
    @Test
    fun `fault matchers, allowlist, DB socket cap, and mmap flags construct without installing seccomp`() {
        val fileMatcher =
            SyscallMatcher.on(
                SyscallTarget.FileWrite(),
                StackFrameFilter.Matching.of("demo.TempWriter", "writeAndSync"),
            )
        val openMatcher =
            SyscallMatcher.on(
                SyscallTarget.Open(),
                StackFrameFilter.Matching.of("demo.TempWriter"),
            )
        val fault =
            SyscallFault
                .builder()
                .matcher(fileMatcher)
                .errno(FaultErrno.Standard.ENOSPC)
                .skipOccurrences(1)
                .maxInjections(2)
                .requireMatched(true)
                .includeUnboundThreads(true)
                .ignoreJvmAndClasspathReads(true)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build()
        assertEquals(FaultErrno.Standard.ENOSPC, fault.errno)
        assertEquals("ENOSPC", fault.errno.displayName)
        assertEquals(1, fault.skipOccurrences)
        assertEquals(2, fault.maxInjections)
        assertFalse(fault.onlyWithinScopeTasks)
        assertTrue(fault.ignoreJvmAndClasspathReads)

        val openFault =
            SyscallFault
                .builder()
                .matcher(openMatcher)
                .errno(FaultErrno.Standard.EMFILE)
                .build()
        assertEquals(FaultErrno.Standard.EMFILE, openFault.errno)
        assertEquals("EMFILE", openFault.errno.displayName)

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
        assertFalse(defaultIoSpec.diskPolicy.allowFileBackedMmap)

        val mmapAllowedSpec =
            IoBoundarySpec
                .builder()
                .scopeName("tricky-io-mmap")
                .diskPolicy(DiskPolicy.Unrestricted(allowFileBackedMmap = true))
                .build()
        assertTrue(mmapAllowedSpec.diskPolicy.allowFileBackedMmap)
    }

    @Test
    fun `ProfilerAssertionError hierarchy supports exhaustive when across all subclasses`() {
        assertEquals("sbob", classifyProfilerError(SbobAssertionError("sbob-failure")))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(SbobAssertionError::class.java))
        assertTrue(BridgeAssertionError::class.java.isAssignableFrom(SbobEscapeAssertionError::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(SbobEscapeAssertionError::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(MazewallAssertionError::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(BarrierTimeoutException::class.java))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(FaultNotTriggeredException::class.java))
    }

    private fun classifyProfilerError(error: ProfilerAssertionError): String =
        when (error) {
            is SbobAssertionError -> "sbob"
            is MazewallAssertionError -> "mazewall"
            is BarrierTimeoutException -> "barrier-timeout"
            is FaultNotTriggeredException -> "fault-not-triggered"
            is BridgeAssertionError -> "bridge"
        }
}
