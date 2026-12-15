@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.landlock

import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.LandlockNetPortAttrSegment
import io.mazewall.ffi.memory.LandlockPathBeneathAttrSegment
import io.mazewall.ffi.memory.LandlockRulesetAttrSegment
import io.mazewall.ffi.memory.unwrap
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.lifecycle.testAcquisition
import io.mazewall.platform.subprocess.ElfLinkage
import io.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

internal class SubprocessLandlockComposerTest {
    private fun rulesetEngine(
        failAddRuleOnPort: Boolean = false,
        failRestrict: Boolean = false,
    ): Pair<MockNativeEngine, MutableList<Pair<Int, Long>>> {
        val addedRules = mutableListOf<Pair<Int, Long>>()
        var capturedNetMask = 0L
        var capturedScopedMask = 0L
        val engine =
            object : MockNativeEngine() {
                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    when (nr) {
                        NativeConstants.LANDLOCK_CREATE_RULESET_NR -> {
                            val attr = LandlockRulesetAttrSegment((a1 as NativeArg.MemoryArg).value.unwrap)
                            capturedNetMask = attr.getHandledAccessNet()
                            capturedScopedMask = attr.getScoped()
                            addedRules.add(0 to capturedNetMask)
                            addedRules.add(-1 to capturedScopedMask)
                            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(77L).testAcquisition()
                        }
                        NativeConstants.LANDLOCK_ADD_RULE_NR -> {
                            val ruleType = (a2 as NativeArg.LongArg).value.toInt()
                            val argSeg = (a3 as NativeArg.MemoryArg).value.unwrap
                            if (ruleType == NativeConstants.LANDLOCK_RULE_NET_PORT) {
                                if (failAddRuleOnPort) {
                                    LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                                } else {
                                    val portAttr = LandlockNetPortAttrSegment(argSeg)
                                    addedRules.add(ruleType to portAttr.getPort())
                                    LinuxNative.SyscallResult.Success(0L)
                                }
                            } else {
                                val pathAttr = LandlockPathBeneathAttrSegment(argSeg)
                                addedRules.add(ruleType to pathAttr.getAllowedAccess())
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> {
                            val flags = (a2 as NativeArg.LongArg).value
                            assertEquals(0L, flags, "Subprocess Landlock must NEVER use TSYNC")
                            if (failRestrict) {
                                LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(91L) }
        return engine to addedRules
    }

    @Test
    fun `negotiates ABI 0 strictly vs BEST_EFFORT_LINUX and ABI 4 net rules`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = tempDir.resolve("tool")
        Files.write(fakeExec, byteArrayOf(0))
        val (engine, _) = rulesetEngine()

        val strictSpec =
            MazewallProcess
                .builder(fakeExec)
                .workingDir(tempDir)
                .withoutSystemLibraries()
                .buildSpec()
        assertThrows<UnsupportedKernelFeatureException> {
            SubprocessLandlockComposer.prepare(strictSpec, mapOf(fakeExec to ElfLinkage.Static), abi = 0, native = engine)
        }

        val bestEffortSpec =
            MazewallProcess
                .builder(fakeExec)
                .workingDir(tempDir)
                .withoutSystemLibraries()
                .degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                .buildSpec()
        val skipped =
            SubprocessLandlockComposer.prepare(
                bestEffortSpec,
                mapOf(fakeExec to ElfLinkage.Static),
                abi = 0,
                native = engine,
            )
        assertEquals(SubprocessLandlockRuleset.Skipped, skipped)
        skipped.close()

        val netStrict =
            MazewallProcess
                .builder(fakeExec)
                .workingDir(tempDir)
                .withoutSystemLibraries()
                .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443, 8443)))
                .buildSpec()
        assertThrows<UnsupportedKernelFeatureException> {
            SubprocessLandlockComposer.prepare(netStrict, mapOf(fakeExec to ElfLinkage.Static), abi = 3, native = engine)
        }

        val netBestEffort =
            MazewallProcess
                .builder(fakeExec)
                .workingDir(tempDir)
                .withoutSystemLibraries()
                .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)))
                .degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                .buildSpec()
        SubprocessLandlockComposer
            .prepare(
            netBestEffort,
            mapOf(fakeExec to ElfLinkage.Static),
            abi = 3,
            native = engine,
        ).use { ruleset ->
            val prepared = ruleset as SubprocessLandlockRuleset.Prepared
            assertFalse(prepared.netRestricted)
            assertFalse(prepared.ipcScoped)
        }
    }

    @Test
    fun `configures net port rules, ABI v6 IPC scope, non-dir char devices, and rollback`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = tempDir.resolve("tool")
        val roFile = tempDir.resolve("ro.txt")
        val roDir = Files.createDirectory(tempDir.resolve("rodir"))
        val rwDir = Files.createDirectory(tempDir.resolve("rwdir"))
        val rwNewFile = tempDir.resolve("rwdir").resolve("new-output.txt")
        val interp = tempDir.resolve("ld-linux.so")
        Files.write(fakeExec, byteArrayOf(0))
        Files.writeString(roFile, "data")
        Files.write(interp, byteArrayOf(0))

        val (engine, added) = rulesetEngine()
        val spec =
            MazewallProcess
                .builder(fakeExec)
                .workingDir(tempDir)
                .allowReadOnly(roFile, roDir)
                .allowReadWrite(rwDir, rwNewFile)
                .procAccess(ProcAccess.BASIC_SYSINFO)
                .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443, 8080)))
                .buildSpec()

        SubprocessLandlockComposer
            .prepare(
            spec = spec,
            executableLinkages = mapOf(fakeExec to ElfLinkage.Dynamic("/lib/ld.so", interp)),
            abi = 6,
            native = engine,
        ).use { ruleset ->
            val prepared = ruleset as SubprocessLandlockRuleset.Prepared
            assertTrue(prepared.netRestricted)
            assertTrue(prepared.ipcScoped)
            assertEquals(Landlock.LANDLOCK_ACCESS_NET_BIND_TCP or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP, added[0].second)
            assertEquals(LandlockIpcScope.SIGNALS_AND_ABSTRACT_UNIX.kernelMask, added[1].second)
            val ports = added.filter { it.first == NativeConstants.LANDLOCK_RULE_NET_PORT }.map { it.second }
            assertEquals(listOf(443L, 8080L), ports)
            assertEquals(LandlockApplyResult.Applied, prepared.enforce())
        }

        // Verify add_rule failure rolls back cleanly without leaking FDs
        val (failingEngine, _) = rulesetEngine(failAddRuleOnPort = true)
        val closedFds = mutableListOf<Int>()
        failingEngine.fileSystem.onClose = { fd ->
            closedFds.add(fd.value)
            LinuxNative.SyscallResult.Success(0L)
        }
        assertThrows<IllegalStateException> {
            SubprocessLandlockComposer.prepare(spec, mapOf(fakeExec to ElfLinkage.Static), abi = 6, native = failingEngine)
        }
        assertEquals(77, closedFds.last())
        assertTrue(closedFds.dropLast(1).all { it == 91 })

        // Verify restrict failure returns Rejected
        val (restrictFailEngine, _) = rulesetEngine(failRestrict = true)
        SubprocessLandlockComposer.prepare(spec, mapOf(fakeExec to ElfLinkage.Static), abi = 6, native = restrictFailEngine).use { ruleset ->
            val outcome = (ruleset as SubprocessLandlockRuleset.Prepared).enforce()
            assertTrue(outcome is LandlockApplyResult.Rejected)
        }
    }

    @Test
    fun `Landlock calculateFinalAccess strips directory bits on char device dev null`(
        @TempDir tempDir: Path,
    ) {
        val (engine, added) = rulesetEngine()
        val devNull = Path.of("/dev/null")
        val policy =
            MazewallProcess
                .builder(devNull)
                .withoutSystemLibraries()
                .allowReadOnly(devNull)
                .buildSpec()
        SubprocessLandlockComposer.prepare(policy, emptyMap(), abi = 5, native = engine).use { _ ->
            val ruleMasks = added.filter { it.first == NativeConstants.LANDLOCK_RULE_PATH_BENEATH }.map { it.second }
            assertTrue(ruleMasks.isNotEmpty())
            assertTrue(ruleMasks.all { (it and Landlock.LANDLOCK_ACCESS_FS_READ_DIR) == 0L })
        }

        // Direct test of Landlock.calculateFinalAccess path on char device and symlink
        val method =
            Landlock::class.java.getDeclaredMethod(
                "calculateFinalAccess",
                Long::class.javaPrimitiveType,
                Boolean::class.javaPrimitiveType,
                String::class.java,
            )
        method.isAccessible = true
        val fullMask = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR or Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE
        val result = method.invoke(Landlock, fullMask, false, "/dev/null") as Long
        assertEquals(Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE, result)

        val link = Files.createSymbolicLink(tempDir.resolve("link"), devNull)
        val symlinkResult = method.invoke(Landlock, fullMask, false, link.toString()) as Long
        assertEquals(fullMask, symlinkResult)
    }

    @Test
    fun `SystemTlsCertDiscovery resolves symlink target ancestors and fails closed when empty`(
        @TempDir tempDir: Path,
    ) {
        val certDir = Files.createDirectory(tempDir.resolve("certs"))
        val realTargetDir = Files.createDirectory(tempDir.resolve("ca-trust"))
        val realBundle = Files.writeString(realTargetDir.resolve("bundle.crt"), "cert")
        Files.createSymbolicLink(certDir.resolve("ca-bundle.crt"), realBundle)

        val discovered = SystemTlsCertDiscovery.discoverTrustPaths(listOf(certDir, tempDir.resolve("missing")))
        assertTrue(discovered.contains(certDir.toRealPath()))
        assertTrue(discovered.contains(realTargetDir.toRealPath()))

        assertThrows<IllegalStateException> {
            SystemTlsCertDiscovery.discoverTrustPaths(listOf(tempDir.resolve("nope1"), tempDir.resolve("nope2")))
        }
    }
}
