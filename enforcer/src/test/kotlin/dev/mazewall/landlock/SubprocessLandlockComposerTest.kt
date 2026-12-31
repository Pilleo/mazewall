@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.landlock

import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.LandlockNetPortAttrSegment
import dev.mazewall.ffi.memory.LandlockPathBeneathAttrSegment
import dev.mazewall.ffi.memory.LandlockRulesetAttrSegment
import dev.mazewall.ffi.memory.readString
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.subprocess.ElfLinkage
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

private const val S_IFCHR: Int = 0x2000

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
                            val attr = LandlockRulesetAttrSegment.of((a1 as NativeArg.MemoryArg).value)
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
                                val pathAttr = LandlockPathBeneathAttrSegment.of(a3.value)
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
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFREG)
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, 1L)
            LinuxNative.SyscallResult.Success(0L)
        }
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
        skipped.retire()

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
        ).retireAfter { ruleset ->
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
        val rwExistingFile = Files.writeString(rwDir.resolve("existing-output.txt"), "ok")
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
                .allowReadWrite(rwDir, rwExistingFile)
                .procAccess(ProcAccess.BASIC_SYSINFO)
                .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443, 8080)))
                .buildSpec()

        SubprocessLandlockComposer
            .prepare(
            spec = spec,
            executableLinkages = mapOf(fakeExec to ElfLinkage.Dynamic("/lib/ld.so", interp)),
            abi = 6,
            native = engine,
        ).retireAfter { ruleset ->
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
        SubprocessLandlockComposer.prepare(spec, mapOf(fakeExec to ElfLinkage.Static), abi = 6, native = restrictFailEngine).retireAfter { ruleset ->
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
        SubprocessLandlockComposer.prepare(policy, emptyMap(), abi = 5, native = engine).retireAfter { _ ->
            val ruleMasks = added.filter { it.first == NativeConstants.LANDLOCK_RULE_PATH_BENEATH }.map { it.second }
            assertTrue(ruleMasks.isNotEmpty())
            assertTrue(ruleMasks.all { (it and Landlock.LANDLOCK_ACCESS_FS_READ_DIR) == 0L })
        }

        val fullMask = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR or Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE
        val charDevEngine =
            MockNativeEngine().apply {
                fileSystem.onFstat = { _, buf ->
                    buf.writeInt(Layouts.STAT_MODE_OFFSET, S_IFCHR)
                    buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
                    buf.writeLong(Layouts.STAT_INO_OFFSET, 1L)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        val fd = TestFileDescriptors.replace<FileDescriptorRole.OPath>(92)
        val result = Landlock.calculateFinalAccess(fullMask, false, "/dev/null", fd, charDevEngine)
        assertEquals(Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE, result)

        val symlinkEngine =
            MockNativeEngine().apply {
                fileSystem.onFstat = { _, buf ->
                    buf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFLNK)
                    buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
                    buf.writeLong(Layouts.STAT_INO_OFFSET, 2L)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        val link = Files.createSymbolicLink(tempDir.resolve("link"), devNull)
        val symlinkResult = Landlock.calculateFinalAccess(fullMask, false, link.toString(), fd, symlinkEngine)
        assertEquals(fullMask, symlinkResult)

        // fstat ENOSYS must fail closed instead of falling back to string Path.of
        val enosysEngine = MockNativeEngine()
        assertThrows<IllegalStateException> {
            Landlock.calculateFinalAccess(fullMask, false, "/dev/null", fd, enosysEngine)
        }
        assertThrows<IllegalStateException> {
            Landlock.fstatFileType(fd, enosysEngine)
        }
        assertThrows<IllegalStateException> {
            Landlock.classifyOpenedPathOrThrow(fd, "/dev/null", enosysEngine)
        }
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

    @Test
    fun `char device grants give write access only to null and zero while random devices stay read-only`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = Files.write(tempDir.resolve("tool"), byteArrayOf(0))
        val fdToPath = mutableMapOf<Int, String>()
        val pathToMask = mutableMapOf<String, Long>()
        var nextFd = 100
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
                        NativeConstants.LANDLOCK_CREATE_RULESET_NR ->
                            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(77L).testAcquisition()
                        NativeConstants.LANDLOCK_ADD_RULE_NR -> {
                            val pathAttr = LandlockPathBeneathAttrSegment.of((a3 as NativeArg.MemoryArg).value)
                            val path = fdToPath[pathAttr.getParentFd()]
                            if (path != null) {
                                pathToMask[path] = pathAttr.getAllowedAccess()
                            }
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        engine.fileSystem.onOpen = { pathSeg, _, _ ->
            val fd = nextFd++
            fdToPath[fd] = pathSeg.readString(0L)
            LinuxNative.SyscallResult.Success(fd.toLong())
        }
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(Layouts.STAT_MODE_OFFSET, S_IFCHR)
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, 1L)
            LinuxNative.SyscallResult.Success(0L)
        }

        val spec =
            MazewallProcess
                .builder(fakeExec)
                .withoutSystemLibraries()
                .buildSpec()
        SubprocessLandlockComposer.prepare(spec, mapOf(fakeExec to ElfLinkage.Static), abi = 5, native = engine).retireAfter { _ ->
            val devNullMask = pathToMask[Path.of("/dev/null").toRealPath().toString()]
            val devZeroMask = pathToMask[Path.of("/dev/zero").toRealPath().toString()]
            val urandomMask = pathToMask[Path.of("/dev/urandom").toRealPath().toString()]
            val randomMask = pathToMask[Path.of("/dev/random").toRealPath().toString()]

            val expectedRw =
                Landlock.LANDLOCK_ACCESS_FS_READ_FILE or
                    Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or
                    Landlock.LANDLOCK_ACCESS_FS_TRUNCATE
            assertEquals(expectedRw, devNullMask)
            assertEquals(expectedRw, devZeroMask)
            assertEquals(Landlock.LANDLOCK_ACCESS_FS_READ_FILE, urandomMask)
            assertEquals(Landlock.LANDLOCK_ACCESS_FS_READ_FILE, randomMask)
        }
    }

    @Test
    fun `validateFilesystemAbiSupport rejects renameat renameat2 and linkat below ABI_REFER`() {
        for (syscall in listOf(Syscall.RENAMEAT, Syscall.RENAMEAT2, Syscall.LINKAT)) {
            val policy =
                PolicyDefinition<PolicyScope.ProcessWideSafe>(
                    defaultAction = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                    syscallActions = mapOf(syscall to SeccompAction.ACT_ALLOW),
                )
            val failure =
                assertThrows<UnsupportedOperationException> {
                    Landlock.validateFilesystemAbiSupport(
                        abi = LandlockRules.ABI_REFER - 1,
                        policy = policy,
                        fallback = Platform.FallbackBehavior.FAIL,
                    )
                }
            assertTrue(failure.message.orEmpty().contains("ABI v1"), "Expected ABI error for $syscall")
        }
    }

    @Test
    fun `enforce passes LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON only when logNewExec is true on ABI 7+`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = Files.write(tempDir.resolve("tool"), byteArrayOf(0))
        val restrictFlags = mutableListOf<Long>()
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
                        NativeConstants.LANDLOCK_CREATE_RULESET_NR ->
                            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(77L).testAcquisition()
                        NativeConstants.LANDLOCK_ADD_RULE_NR -> LinuxNative.SyscallResult.Success(0L)
                        NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> {
                            restrictFlags.add((a2 as NativeArg.LongArg).value)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(91L) }

        val spec = MazewallProcess.builder(fakeExec).withoutSystemLibraries().buildSpec()
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFREG)
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, 1L)
            LinuxNative.SyscallResult.Success(0L)
        }
        SubprocessLandlockComposer.prepare(spec, emptyMap(), abi = 7, native = engine).retireAfter { ruleset ->
            assertEquals(LandlockApplyResult.Applied, (ruleset as SubprocessLandlockRuleset.Prepared).enforce(logNewExec = true))
        }
        SubprocessLandlockComposer.prepare(spec, emptyMap(), abi = 6, native = engine).retireAfter { ruleset ->
            assertEquals(LandlockApplyResult.Applied, (ruleset as SubprocessLandlockRuleset.Prepared).enforce(logNewExec = true))
        }
        SubprocessLandlockComposer.prepare(spec, emptyMap(), abi = 7, native = engine).retireAfter { ruleset ->
            assertEquals(LandlockApplyResult.Applied, (ruleset as SubprocessLandlockRuleset.Prepared).enforce(logNewExec = false))
        }

        assertEquals(listOf(Landlock.LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON, 0L, 0L), restrictFlags)
    }

    @Test
    fun `refuses granting write access to filesystem root for nonexistent root child`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = tempDir.resolve("tool")
        Files.write(fakeExec, byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        val spec =
            MazewallProcess
                .builder(fakeExec)
                .allowReadWrite(Path.of("/nonexistent-mazewall-root-child.log"))
                .withoutSystemLibraries()
                .buildSpec()
        assertThrows<IllegalArgumentException> {
            SubprocessLandlockComposer.prepare(spec, emptyMap(), abi = 5, native = MockNativeEngine())
        }
    }

    @Test
    fun `refuses missing and dangling-symlink single-file read-write grants without parent escalation`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = Files.write(tempDir.resolve("tool"), byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        val missingFile = tempDir.resolve("missing.json")
        val danglingLink = Files.createSymbolicLink(tempDir.resolve("dangling.json"), tempDir.resolve("target-gone.json"))
        val realFile = Files.writeString(tempDir.resolve("real.json"), "{}")
        val liveLink = Files.createSymbolicLink(tempDir.resolve("live.json"), realFile)

        for (candidate in listOf(missingFile, danglingLink, liveLink)) {
            val spec =
                MazewallProcess
                    .builder(fakeExec)
                    .allowReadWrite(candidate)
                    .withoutSystemLibraries()
                    .buildSpec()
            assertThrows<IllegalArgumentException> {
                SubprocessLandlockComposer.prepare(spec, emptyMap(), abi = 6, native = rulesetEngine().first)
            }
        }
    }

    @Test
    fun `collectPathGrants emits expected access masks for executable, ro, and rw grants`(
        @TempDir tempDir: Path,
    ) {
        val fakeExec = Files.write(tempDir.resolve("tool"), byteArrayOf(0))
        val roFile = Files.writeString(tempDir.resolve("ro.txt"), "data")
        val rwDir = Files.createDirectory(tempDir.resolve("rwdir"))
        val fdToPath = mutableMapOf<Int, String>()
        val pathToMask = mutableMapOf<String, Long>()
        var nextFd = 200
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
                        NativeConstants.LANDLOCK_CREATE_RULESET_NR ->
                            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(77L).testAcquisition()
                        NativeConstants.LANDLOCK_ADD_RULE_NR -> {
                            val pathAttr = LandlockPathBeneathAttrSegment.of((a3 as NativeArg.MemoryArg).value)
                            fdToPath[pathAttr.getParentFd()]?.let { pathToMask[it] = pathAttr.getAllowedAccess() }
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        engine.fileSystem.onOpen = { pathSeg, _, _ ->
            val fd = nextFd++
            fdToPath[fd] = pathSeg.readString(0L)
            LinuxNative.SyscallResult.Success(fd.toLong())
        }
        engine.fileSystem.onFstat = { fd, buf ->
            val path = fdToPath[fd.value]
            val mode = if (path == rwDir.toRealPath().toString()) NativeConstants.S_IFDIR else NativeConstants.S_IFREG
            buf.writeInt(Layouts.STAT_MODE_OFFSET, mode)
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, fd.value.toLong())
            LinuxNative.SyscallResult.Success(0L)
        }

        val spec =
            MazewallProcess
                .builder(fakeExec)
                .withoutSystemLibraries()
                .allowReadOnly(roFile)
                .allowReadWrite(rwDir)
                .buildSpec()
        SubprocessLandlockComposer.prepare(spec, mapOf(fakeExec to ElfLinkage.Static), abi = 5, native = engine).retireAfter { _ ->
            assertEquals(
                Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_EXECUTE,
                pathToMask[fakeExec.toRealPath().toString()],
            )
            assertEquals(
                Landlock.LANDLOCK_ACCESS_FS_READ_FILE,
                pathToMask[roFile.toRealPath().toString()],
            )
            val rwMask = pathToMask[rwDir.toRealPath().toString()] ?: 0L
            assertTrue((rwMask and Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE) != 0L)
            assertTrue((rwMask and Landlock.LANDLOCK_ACCESS_FS_READ_DIR) != 0L)
            assertTrue((rwMask and Landlock.LANDLOCK_ACCESS_FS_TRUNCATE) != 0L)
        }
    }
}
