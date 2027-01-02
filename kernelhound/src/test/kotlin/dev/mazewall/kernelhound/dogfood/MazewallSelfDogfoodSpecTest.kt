@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.dogfood

import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ThreadLeakPolicy
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.time.Duration

class MazewallSelfDogfoodSpecTest {
    @Test
    fun `audit 1 X-Ray offline read-only spec forbids network, exec, native loads, writes, and FD leaks`() {
        val fixturePrefix = "/tmp/mazewall-dogfood-xray"
        val javaHome = Path.of(System.getProperty("java.home"))
        val readOnlyPrefixes = setOf(fixturePrefix, javaHome.toAbsolutePath().normalize().toString(), javaHome.toRealPath().toString())
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-sbob-xray-offline")
                .networkPolicy(NetworkPolicy.denyAll())
                .descendantPolicy(DescendantPolicy.ForbidExec)
                .diskPolicy(
                    DiskPolicy.Forbidden(
                        allowedReadOnlyPathPrefixes = readOnlyPrefixes,
                        ignoreClasspathJars = true,
                        allowFileBackedMmap = false,
                    ),
                ).forbidNativeLibraryLoads(true)
                .allowIoUring(false)
                .forbidFdLeaks(true)
                .orphanWindow(Duration.ZERO)
                .build()

        assertEquals("dogfood-sbob-xray-offline", spec.scopeName)
        assertEquals(NetworkPolicy.denyAll(), spec.networkPolicy)
        assertEquals(DescendantPolicy.ForbidExec, spec.descendantPolicy)
        assertTrue(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
        assertTrue(spec.forbidFdLeaks)
        val disk = spec.diskPolicy as DiskPolicy.Forbidden
        assertTrue(disk.ignoreClasspathJars)
        assertFalse(disk.allowFileBackedMmap)
        assertEquals(readOnlyPrefixes, disk.allowedReadOnlyPathPrefixes)
        assertTrue(disk.allowedReadWritePathPrefixes.isEmpty())
        assertEquals(Duration.ZERO, spec.orphanWindow)
    }

    @Test
    fun `audit 2 MazewallProcess specs enforce descendant, orphan, exec-FD, and FD-leak hygiene with EPIPE fault and barrier`() {
        val denyAllSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-mazewall-process-deny-all")
                .descendantPolicy(
                    DescendantPolicy.InspectDescendants(
                        forbidOrphanedSubprocesses = true,
                        forbidLeakedExecFds = true,
                    ),
                ).forbidFdLeaks(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val socketPairSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-mazewall-process-socket-pair")
                .descendantPolicy(
                    DescendantPolicy.InspectDescendants(
                        forbidOrphanedSubprocesses = true,
                        forbidLeakedExecFds = false,
                    ),
                ).forbidFdLeaks(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val writeMatcher =
            SyscallMatcher.on(
                SyscallTarget.AnyWrite(),
                StackFrameFilter.Matching.of("dev.mazewall.kernelhound.dogfood.ProxyWriteHelper", "writePayload"),
            )
        val epipeFault =
            SyscallFault
                .builder()
                .matcher(writeMatcher)
                .errno(FaultErrno.Standard.EPIPE)
                .maxInjections(1)
                .build()
        val midWriteBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(10))
                .matcher(writeMatcher)
                .build()

        val denyDesc = denyAllSpec.descendantPolicy as DescendantPolicy.InspectDescendants
        val pairDesc = socketPairSpec.descendantPolicy as DescendantPolicy.InspectDescendants
        assertTrue(denyDesc.forbidOrphanedSubprocesses)
        assertTrue(denyDesc.forbidLeakedExecFds)
        assertTrue(denyAllSpec.forbidFdLeaks)
        assertTrue(pairDesc.forbidOrphanedSubprocesses)
        assertFalse(pairDesc.forbidLeakedExecFds)
        assertTrue(socketPairSpec.forbidFdLeaks)
        assertEquals(FaultErrno.Standard.EPIPE, epipeFault.errno)
        assertEquals("EPIPE", epipeFault.errno.displayName)
        assertEquals(1, epipeFault.maxInjections)
        assertEquals(1, midWriteBarrier.parties)
        assertEquals(Duration.ofSeconds(10), midWriteBarrier.timeout)
    }

    @Test
    fun `audit 4 virtual-thread carrier purity spec checks zero blocking syscalls and bounded futex contention`() {
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("dogfood-vt-carrier-purity")
                .ignoreClasspathJars(true)
                .forbidContendedFutex(false)
                .allowIoUring(false)
                .allowFileBackedMmap(false)
                .build()
        val budgetSpec =
            ContentionBudgetSpec
                .builder()
                .scopeName("dogfood-vt-futex-budget")
                .workers(4)
                .warmupIterations(2)
                .maxFutexWaits(16L)
                .build()

        assertEquals("dogfood-vt-carrier-purity", spec.scopeName)
        assertTrue(spec.ignoreClasspathJars)
        assertFalse(spec.forbidContendedFutex)
        assertFalse(spec.allowIoUring)
        assertFalse(spec.allowFileBackedMmap)
        assertEquals("dogfood-vt-futex-budget", budgetSpec.scopeName)
        assertEquals(4, budgetSpec.workers)
        assertEquals(2, budgetSpec.warmupIterations)
        assertEquals(16L, budgetSpec.maxFutexWaits)
    }

    @Test
    fun `audit 5 native thread and FD hygiene spec forbids native thread leaks, FD leaks, exec FD leaks, and orphans`() {
        val strictSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-native-thread-and-fd-hygiene")
                .threadLeakPolicy(ThreadLeakPolicy.forbidNative())
                .forbidFdLeaks(true)
                .descendantPolicy(
                    DescendantPolicy.InspectDescendants(
                        forbidOrphanedSubprocesses = true,
                        forbidLeakedExecFds = true,
                    ),
                ).orphanWindow(Duration.ZERO)
                .build()

        assertEquals("dogfood-native-thread-and-fd-hygiene", strictSpec.scopeName)
        val threads = strictSpec.threadLeakPolicy as ThreadLeakPolicy.Forbid
        assertTrue(threads.nativeOsThreads)
        assertFalse(threads.platformThreads)
        assertTrue(strictSpec.forbidFdLeaks)
        val desc = strictSpec.descendantPolicy as DescendantPolicy.InspectDescendants
        assertTrue(desc.forbidLeakedExecFds)
        assertTrue(desc.forbidOrphanedSubprocesses)
        assertEquals(Duration.ZERO, strictSpec.orphanWindow)
    }

    @Test
    fun `audit 6 syscall fault fail-closed spec covers EIO and EMFILE with native thread and FD leak checks`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-syscall-fault-fail-closed")
                .threadLeakPolicy(ThreadLeakPolicy.forbidNative())
                .forbidFdLeaks(true)
                .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true))
                .orphanWindow(Duration.ZERO)
                .build()
        val eioFault =
            SyscallFault
                .builder()
                .matcher(
                    SyscallMatcher.on(
                        SyscallTarget.AnyWrite(),
                        StackFrameFilter.Matching.of("dev.mazewall.kernelhound.dogfood.ProxyWriteHelper", "writePayload"),
                    ),
                ).errno(FaultErrno.Standard.EIO)
                .maxInjections(1)
                .build()
        val emfileFault =
            SyscallFault
                .builder()
                .matcher(
                    SyscallMatcher.on(
                        SyscallTarget.Open(),
                        StackFrameFilter.Matching.of("dev.mazewall.kernelhound.dogfood.DogfoodCatalogReader", "readExactFile"),
                    ),
                ).errno(FaultErrno.Standard.EMFILE)
                .maxInjections(1)
                .build()

        assertTrue((spec.threadLeakPolicy as ThreadLeakPolicy.Forbid).nativeOsThreads)
        assertTrue(spec.forbidFdLeaks)
        assertEquals(FaultErrno.Standard.EIO, eioFault.errno)
        assertEquals("EIO", eioFault.errno.displayName)
        assertEquals(FaultErrno.Standard.EMFILE, emfileFault.errno)
        assertEquals("EMFILE", emfileFault.errno.displayName)
    }
}
