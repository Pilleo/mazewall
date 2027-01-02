@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.dogfood

import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelFaultErrno
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.PortalKernelHound
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

class MazewallSelfDogfoodSpecTest {
    @Test
    fun `audit 1 X-Ray offline read-only spec forbids network, exec, native loads, writes, and FD leaks`() {
        val fixturePrefix = "/tmp/mazewall-dogfood-xray"
        val javaHome = Path.of(System.getProperty("java.home"))
        val readOnlyPrefixes = listOf(fixturePrefix, javaHome.toAbsolutePath().normalize().toString(), javaHome.toRealPath().toString()).distinct()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-sbob-xray-offline")
                .forbidExternalNetwork(true)
                .forbidDnsLookups(true)
                .forbidDatagramSockets(true)
                .forbidUnixDomainSockets(true)
                .forbidBindListen(true)
                .forbidAccept(true)
                .forbidProcessExec(true)
                .forbidNativeLibraryLoads(true)
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .allowIoUring(false)
                .allowFileBackedMmap(false)
                .forbidFdLeaks(true)
                .allowReadOnlyPathPrefixes(readOnlyPrefixes)
                .orphanWindow(Duration.ZERO)
                .build()

        assertEquals("dogfood-sbob-xray-offline", spec.scopeName)
        assertTrue(spec.forbidExternalNetwork)
        assertTrue(spec.forbidDnsLookups)
        assertTrue(spec.forbidDatagramSockets)
        assertTrue(spec.forbidUnixDomainSockets)
        assertTrue(spec.forbidBindListen)
        assertTrue(spec.forbidAccept)
        assertTrue(spec.forbidProcessExec)
        assertTrue(spec.forbidNativeLibraryLoads)
        assertFalse(spec.forbidDiskWritesOnly)
        assertTrue(spec.forbidDiskIo)
        assertTrue(spec.ignoreClasspathJars)
        assertFalse(spec.allowIoUring)
        assertFalse(spec.allowFileBackedMmap)
        assertTrue(spec.forbidFdLeaks)
        assertEquals(readOnlyPrefixes.toSet(), spec.allowedReadOnlyPathPrefixes)
        assertTrue(spec.allowedReadWritePathPrefixes.isEmpty())
        assertEquals(Duration.ZERO, spec.orphanWindow)
    }

    @Test
    fun `audit 2 MazewallProcess specs enforce descendant, orphan, exec-FD, and FD-leak hygiene with EPIPE fault and barrier`() {
        val denyAllSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-mazewall-process-deny-all")
                .inspectDescendantProcesses(true)
                .forbidOrphanedSubprocesses(true)
                .forbidLeakedExecFds(true)
                .forbidFdLeaks(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val socketPairSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-mazewall-process-socket-pair")
                .inspectDescendantProcesses(true)
                .forbidOrphanedSubprocesses(true)
                .forbidLeakedExecFds(false)
                .forbidFdLeaks(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val writeMatcher = SyscallMatchers.writeFromStack("dev.mazewall.kernelhound.dogfood.ProxyWriteHelper", "writePayload")
        val epipeFault =
            SyscallFault
                .builder()
                .matcher(writeMatcher)
                .errno(KernelFaultErrno.EPIPE)
                .maxInjections(1)
                .build()
        val midWriteBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(10))
                .matcher(writeMatcher)
                .build()

        assertTrue(denyAllSpec.inspectDescendantProcesses)
        assertTrue(denyAllSpec.forbidOrphanedSubprocesses)
        assertTrue(denyAllSpec.forbidLeakedExecFds)
        assertTrue(denyAllSpec.forbidFdLeaks)
        assertTrue(socketPairSpec.inspectDescendantProcesses)
        assertTrue(socketPairSpec.forbidOrphanedSubprocesses)
        assertFalse(socketPairSpec.forbidLeakedExecFds)
        assertTrue(socketPairSpec.forbidFdLeaks)
        assertEquals(KernelFaultErrno.EPIPE.errno, epipeFault.errno)
        assertEquals("EPIPE", epipeFault.errnoName)
        assertEquals(1, epipeFault.maxInjections)
        assertEquals(1, midWriteBarrier.parties)
        assertEquals(Duration.ofSeconds(10), midWriteBarrier.timeout)
    }

    @Test
    fun `audit 3 Portals v5 two-domain specs isolate worker and host callback domains with forbidFdLeaks`() {
        val catalogPrefix = "/tmp/mazewall-dogfood-portal-catalog"
        val workerSpec =
            PortalKernelHound.workerBoundarySpec(grantedCapabilities = emptyList()) { builder ->
                builder.forbidFdLeaks(true).orphanWindow(Duration.ZERO)
            }
        val hostSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-portal-host-callback")
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .forbidExternalNetwork(true)
                .forbidDnsLookups(true)
                .forbidProcessExec(true)
                .forbidFdLeaks(true)
                .allowIoUring(false)
                .allowFileBackedMmap(false)
                .allowReadOnlyPathPrefixes(catalogPrefix)
                .orphanWindow(Duration.ZERO)
                .build()

        assertTrue(workerSpec.forbidDiskIo)
        assertFalse(workerSpec.forbidDiskWritesOnly)
        assertTrue(workerSpec.forbidExternalNetwork)
        assertTrue(workerSpec.forbidFdLeaks)
        assertFalse(workerSpec.allowIoUring)
        assertFalse(workerSpec.allowFileBackedMmap)
        assertEquals(Duration.ZERO, workerSpec.orphanWindow)

        assertTrue(hostSpec.forbidDiskIo)
        assertFalse(hostSpec.forbidDiskWritesOnly)
        assertTrue(hostSpec.forbidExternalNetwork)
        assertTrue(hostSpec.forbidDnsLookups)
        assertTrue(hostSpec.forbidProcessExec)
        assertTrue(hostSpec.forbidFdLeaks)
        assertFalse(hostSpec.allowIoUring)
        assertFalse(hostSpec.allowFileBackedMmap)
        assertEquals(setOf(catalogPrefix), hostSpec.allowedReadOnlyPathPrefixes)
        assertTrue(hostSpec.allowedReadWritePathPrefixes.isEmpty())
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
    fun `MazewallSelfDogfoodKernelTest satisfies FreshJvm annotations, isolation, shutdown, and public sbob import invariants`() {
        val specPath = resolveModuleSource("src/test/kotlin/dev/mazewall/kernelhound/dogfood/MazewallSelfDogfoodSpecTest.kt")
        val kernelPath = resolveModuleSource("src/freshJvmTest/kotlin/dev/mazewall/kernelhound/dogfood/MazewallSelfDogfoodKernelTest.kt")
        val specSource = Files.readString(specPath)
        val kernelSource = Files.readString(kernelPath)

        val internalImportPattern = Regex("(?m)^\\s*import\\s+" + Regex.escape(listOf("dev", "mazewall", "sbob", "core", "internal").joinToString(".")))
        val sleepCallToken = listOf("Thread", "sleep(").joinToString(".")
        assertFalse(internalImportPattern.containsMatchIn(specSource), "MazewallSelfDogfoodSpecTest must not import internal sbob packages")
        assertFalse(internalImportPattern.containsMatchIn(kernelSource), "MazewallSelfDogfoodKernelTest must not import internal sbob packages")
        assertFalse(sleepCallToken in specSource, "Avoid blocking sleep calls in dogfood spec test")
        assertFalse(sleepCallToken in kernelSource, "Avoid blocking sleep calls in dogfood kernel test")

        assertTrue("@NeedsFreshJvm" in kernelSource, "Expected @NeedsFreshJvm on MazewallSelfDogfoodKernelTest")
        assertTrue("@EnabledIfLinuxAndSupported" in kernelSource, "Expected @EnabledIfLinuxAndSupported on MazewallSelfDogfoodKernelTest")
        assertTrue("class MazewallSelfDogfoodKernelTest : BaseIntegrationTest()" in kernelSource)
        assertTrue("denyChildProcessFork(false)" in kernelSource, "Expected explicit denyChildProcessFork(false) in Audit 2")

        val testCount = Regex("""(?m)^\s*@Test\b""").findAll(kernelSource).count()
        val isolatedCount = Regex("""IsolatedProcessTester\.runIsolatedMethod\(javaClass\.name,\s*"[^"]+"\)""").findAll(kernelSource).count()
        val shutdownCount = Regex("""KernelHound\.shutdown\(\)""").findAll(kernelSource).count()

        assertEquals(6, testCount, "Expected exactly 6 @Test audits in MazewallSelfDogfoodKernelTest")
        assertEquals(6, isolatedCount, "Expected each @Test audit to dispatch via IsolatedProcessTester.runIsolatedMethod")
        assertTrue(shutdownCount >= 6, "Expected KernelHound.shutdown() in finally of all 6 isolated methods, found $shutdownCount")
    }

    @Test
    fun `audit 5 native thread and FD hygiene spec forbids native thread leaks, FD leaks, exec FD leaks, and orphans`() {
        val strictSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-native-thread-and-fd-hygiene")
                .forbidNativeThreadLeaks(true)
                .forbidFdLeaks(true)
                .forbidLeakedExecFds(true)
                .inspectDescendantProcesses(true)
                .forbidOrphanedSubprocesses(true)
                .orphanWindow(Duration.ZERO)
                .build()

        assertEquals("dogfood-native-thread-and-fd-hygiene", strictSpec.scopeName)
        assertTrue(strictSpec.forbidNativeThreadLeaks)
        assertTrue(strictSpec.forbidFdLeaks)
        assertTrue(strictSpec.forbidLeakedExecFds)
        assertTrue(strictSpec.inspectDescendantProcesses)
        assertTrue(strictSpec.forbidOrphanedSubprocesses)
        assertEquals(Duration.ZERO, strictSpec.orphanWindow)
    }

    @Test
    fun `audit 6 syscall fault fail-closed spec covers EIO and EMFILE with native thread and FD leak checks`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-syscall-fault-fail-closed")
                .forbidNativeThreadLeaks(true)
                .forbidFdLeaks(true)
                .inspectDescendantProcesses(true)
                .forbidOrphanedSubprocesses(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val eioFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatchers.writeFromStack("dev.mazewall.kernelhound.dogfood.ProxyWriteHelper", "writePayload"))
                .errno(KernelFaultErrno.EIO)
                .maxInjections(1)
                .build()
        val emfileFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatchers.openFromStack("dev.mazewall.kernelhound.dogfood.DogfoodCatalogReader", "readExactFile"))
                .errno(KernelFaultErrno.EMFILE)
                .maxInjections(1)
                .build()

        assertTrue(spec.forbidNativeThreadLeaks)
        assertTrue(spec.forbidFdLeaks)
        assertEquals(KernelFaultErrno.EIO.errno, eioFault.errno)
        assertEquals("EIO", eioFault.errnoName)
        assertEquals(KernelFaultErrno.EMFILE.errno, emfileFault.errno)
        assertEquals("EMFILE", emfileFault.errnoName)
    }

    private fun resolveModuleSource(relativeToTestingModule: String): Path {
        val direct = Path.of(relativeToTestingModule)
        if (Files.isRegularFile(direct)) return direct
        val fromRepoRoot = Path.of("kernelhound").resolve(relativeToTestingModule)
        assertTrue(Files.isRegularFile(fromRepoRoot), "Could not locate source file '$relativeToTestingModule'")
        return fromRepoRoot
    }
}
