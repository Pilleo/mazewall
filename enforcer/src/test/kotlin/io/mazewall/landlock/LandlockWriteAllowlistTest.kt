package io.mazewall.landlock

import io.mazewall.enforcer.api.KernelCapability
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockPlatformProvider
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.diagnostics.MazewallEvents
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.LandlockPathBeneathAttrSegment
import io.mazewall.ffi.memory.LandlockRulesetAttrSegment
import io.mazewall.ffi.memory.readString
import io.mazewall.ffi.memory.unwrap
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.GuardProcessDescriptors
import io.mazewall.platform.lifecycle.testAcquisition
import io.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

@GuardProcessDescriptors
internal class LandlockWriteAllowlistTest {
    private data class RecordedAllowlistCalls(
        val createdFsMasks: MutableList<Long> = mutableListOf(),
        val createdNetMasks: MutableList<Long> = mutableListOf(),
        val addedRuleMasks: MutableList<Long> = mutableListOf(),
        val restrictFlags: MutableList<Long> = mutableListOf(),
        val closedFdRoles: MutableList<FileDescriptorRole> = mutableListOf(),
    )

    @AfterEach
    fun tearDown() {
        MazewallEvents.clear()
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        System.clearProperty("io.mazewall.fallback")
    }

    @Test
    fun `handledWriteFsMask caps bits per ABI v1 through v8 and excludes read bits`() {
        val readBits = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR
        assertEquals(0L, LandlockWriteAllowlist.handledWriteFsMask(0, handleExecute = true))
        assertEquals(0L, LandlockWriteAllowlist.fileWriteMask(0))

        for (abi in 1..8) {
            val writeOnly = LandlockWriteAllowlist.handledWriteFsMask(abi, handleExecute = false)
            val withExec = LandlockWriteAllowlist.handledWriteFsMask(abi, handleExecute = true)
            val fileMask = LandlockWriteAllowlist.fileWriteMask(abi)

            assertEquals(0L, writeOnly and readBits, "ABI v$abi must not handle read bits")
            assertEquals(0L, withExec and readBits, "ABI v$abi +exec must not handle read bits")
            assertEquals(0L, writeOnly and Landlock.LANDLOCK_ACCESS_FS_EXECUTE)
            assertNotEquals(0L, withExec and Landlock.LANDLOCK_ACCESS_FS_EXECUTE)

            assertEquals(abi >= LandlockRules.ABI_REFER, (writeOnly and Landlock.LANDLOCK_ACCESS_FS_REFER) != 0L)
            assertEquals(abi >= LandlockRules.ABI_TRUNCATE, (writeOnly and Landlock.LANDLOCK_ACCESS_FS_TRUNCATE) != 0L)
            assertEquals(abi >= LandlockRules.ABI_IOCTL_DEV, (writeOnly and Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV) != 0L)

            assertEquals(0L, fileMask and Landlock.LANDLOCK_ACCESS_FS_MAKE_REG, "File mask must exclude MAKE_REG")
            assertEquals(0L, fileMask and Landlock.LANDLOCK_ACCESS_FS_REMOVE_FILE, "File mask must exclude REMOVE_FILE")
            assertEquals(0L, fileMask and Landlock.LANDLOCK_ACCESS_FS_REFER, "File mask must exclude REFER")
            assertEquals(0L, fileMask and Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV, "File mask must exclude IOCTL_DEV by default")
            assertNotEquals(0L, fileMask and Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE)
            assertEquals(abi >= LandlockRules.ABI_TRUNCATE, (fileMask and Landlock.LANDLOCK_ACCESS_FS_TRUNCATE) != 0L)

            val dirMask = LandlockWriteAllowlist.dirWriteMask(abi)
            val forbiddenDefaultDirBits =
                Landlock.LANDLOCK_ACCESS_FS_MAKE_CHAR or
                    Landlock.LANDLOCK_ACCESS_FS_MAKE_BLOCK or
                    Landlock.LANDLOCK_ACCESS_FS_MAKE_SOCK or
                    Landlock.LANDLOCK_ACCESS_FS_MAKE_FIFO or
                    Landlock.LANDLOCK_ACCESS_FS_MAKE_SYM or
                    Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV
            assertEquals(0L, dirMask and forbiddenDefaultDirBits, "Dir write mask must strip special-file and IOCTL_DEV bits")
            assertNotEquals(0L, writeOnly and Landlock.LANDLOCK_ACCESS_FS_MAKE_CHAR, "Handled mask must still deny MAKE_CHAR")
            assertNotEquals(0L, writeOnly and Landlock.LANDLOCK_ACCESS_FS_MAKE_BLOCK, "Handled mask must still deny MAKE_BLOCK")
            assertNotEquals(0L, writeOnly and Landlock.LANDLOCK_ACCESS_FS_MAKE_SOCK, "Handled mask must still deny MAKE_SOCK")
            assertNotEquals(0L, writeOnly and Landlock.LANDLOCK_ACCESS_FS_MAKE_FIFO, "Handled mask must still deny MAKE_FIFO")
            assertNotEquals(0L, writeOnly and Landlock.LANDLOCK_ACCESS_FS_MAKE_SYM, "Handled mask must still deny MAKE_SYM")
            if (abi >= LandlockRules.ABI_IOCTL_DEV) {
                assertNotEquals(0L, writeOnly and Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV, "Handled mask must still deny IOCTL_DEV")
            }
        }
    }

    @Test
    fun `installWriteAllowlist installs dir and file masks deduplicates execute overlap and closes FDs`(
        @TempDir tempDir: Path,
    ) {
        val dir = Files.createDirectory(tempDir.resolve("writable-dir"))
        val file = Files.writeString(tempDir.resolve("writable.log"), "ok")
        val overlap = Files.createDirectory(tempDir.resolve("overlap-dir"))

        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 8 })
        val (engine, recorded) = recordingEngine()
        LinuxNative.setEngine(engine)

        val events = mutableListOf<MazewallEvents.Event>()
        MazewallEvents.register { events.add(it) }

        val installation =
            ProcessLockdown.installWriteAllowlist(
                ProcessLockdown.WriteAllowlistSpec(
                    writablePaths = setOf(dir, file, overlap),
                    denyExecute = true,
                    allowedExecutePaths = setOf(overlap),
                    denyTcpBind = true,
                    tsync = true,
                ),
            )

        assertEquals(8, installation.abiVersion)
        assertTrue(installation.processWide)
        assertEquals(3, installation.appliedRuleCount)
        assertTrue(installation.deniedTcpBind)
        assertEquals(LandlockWriteAllowlist.handledWriteFsMask(8, handleExecute = true), installation.handledFilesystemAccessMask)

        assertEquals(listOf(installation.handledFilesystemAccessMask), recorded.createdFsMasks)
        assertEquals(listOf(Landlock.LANDLOCK_ACCESS_NET_BIND_TCP), recorded.createdNetMasks)
        assertEquals(
            listOf(
                LandlockWriteAllowlist.dirWriteMask(8),
                LandlockWriteAllowlist.fileWriteMask(8),
                LandlockWriteAllowlist.dirWriteMask(8) or Landlock.LANDLOCK_ACCESS_FS_EXECUTE,
            ),
            recorded.addedRuleMasks,
        )
        assertEquals(listOf(LANDLOCK_RESTRICT_SELF_TSYNC), recorded.restrictFlags)
        assertEquals(
            listOf(
                FileDescriptorRole.OPath,
                FileDescriptorRole.OPath,
                FileDescriptorRole.OPath,
                FileDescriptorRole.Ruleset,
            ),
            recorded.closedFdRoles,
        )
        val appliedEvent = assertIs<MazewallEvents.LandlockApplied>(events.single())
        assertEquals(8, appliedEvent.abiVersion)
        assertTrue(appliedEvent.processWide)
        assertTrue(ContainmentStateRegistry.processState.landlockPolicy != null, "Process-wide write allowlist must update ContainmentStateRegistry")
    }

    @Test
    fun `installWriteAllowlist caps tcpBind below ABI 4 and supports denyExecute with zero paths`() {
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 3 })
        val (engine, recorded) = recordingEngine()
        LinuxNative.setEngine(engine)

        org.junit.jupiter.api.assertThrows<UnsupportedKernelFeatureException> {
            ProcessLockdown.installWriteAllowlist(
                ProcessLockdown.WriteAllowlistSpec(
                    writablePaths = emptySet(),
                    denyExecute = true,
                    allowedExecutePaths = emptySet(),
                    denyTcpBind = true,
                    tsync = false,
                ),
            )
        }

        val installation =
            ProcessLockdown.installWriteAllowlist(
                ProcessLockdown.WriteAllowlistSpec(
                    writablePaths = emptySet(),
                    denyExecute = true,
                    allowedExecutePaths = emptySet(),
                    denyTcpBind = false,
                    tsync = false,
                ),
            )

        assertEquals(3, installation.abiVersion)
        assertFalse(installation.processWide)
        assertEquals(0, installation.appliedRuleCount)
        assertFalse(installation.deniedTcpBind)
        assertEquals(listOf(0L), recorded.createdNetMasks)
        assertEquals(listOf(0L), recorded.restrictFlags)
        assertTrue(recorded.addedRuleMasks.isEmpty())

        val copyLike =
            ProcessLockdown.installWriteAllowlist(
                ProcessLockdown.WriteAllowlistSpec(
                    writablePaths = emptySet(),
                    denyExecute = true,
                    allowedExecutePaths = emptySet(),
                    denyTcpBind = false,
                    tsync = false,
                ),
            )
        assertEquals(installation, copyLike)
        assertEquals(installation.hashCode(), copyLike.hashCode())
        assertTrue(installation.toString().contains("abiVersion=3"))
    }

    @Test
    fun `installWriteAllowlist handles dev null and dev stdout safely`() {
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 5 })
        val (engine, recorded) = recordingEngine()
        LinuxNative.setEngine(engine)

        val specPaths = linkedSetOf(Path.of("/dev/stdout"), Path.of("/dev/stderr"), Path.of("/dev/stdin"))
        val hasDevNull = Files.exists(Path.of("/dev/null"))
        if (hasDevNull) {
            specPaths.add(Path.of("/dev/null"))
        }

        val installation =
            ProcessLockdown.installWriteAllowlist(
                ProcessLockdown.WriteAllowlistSpec(
                    writablePaths = specPaths,
                    denyExecute = false,
                    denyTcpBind = false,
                    tsync = false,
                ),
            )

        if (hasDevNull) {
            assertTrue(installation.appliedRuleCount >= 1)
            assertTrue(recorded.addedRuleMasks.contains(LandlockWriteAllowlist.fileWriteMask(5)))
        }
        assertFalse(installation.deniedTcpBind)
    }

    @Test
    fun `installWriteAllowlist rejects non-existent non-stdio paths`(
        @TempDir tempDir: Path,
    ) {
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 8 })
        LinuxNative.setEngine(recordingEngine().first)

        assertFailsWith<IllegalArgumentException> {
            ProcessLockdown.installWriteAllowlist(
                ProcessLockdown.WriteAllowlistSpec(writablePaths = setOf(tempDir.resolve("missing"))),
            )
        }
    }

    @Test
    fun `installWriteAllowlist enforces tsync ABI 8 requirement and capability guards`() {
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 7 })
        LinuxNative.setEngine(recordingEngine().first)
        assertFailsWith<UnsupportedKernelFeatureException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec(tsync = true))
        }

        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 0 })
        assertFailsWith<UnsupportedKernelFeatureException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec())
        }

        Platform.setProvider(object : MockPlatformProvider() {
            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Rejected(NativeConstants.EPERM)
        })
        assertFailsWith<IllegalStateException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec())
        }

        Platform.setProvider(object : MockPlatformProvider() {
            override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.ProbeFailed(IllegalStateException("probe boom"))
        })
        assertFailsWith<IllegalStateException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec())
        }

        Platform.setProvider(object : MockPlatformProvider() {
            override fun getOsName(): String = "macOS"
        })
        assertFailsWith<UnsupportedOperationException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec())
        }
    }

    @Test
    fun `installWriteAllowlist rejects virtual thread calls`() {
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 8 })
        LinuxNative.setEngine(recordingEngine().first)

        val failure = AtomicReference<Throwable?>()
        val vt =
            Thread.ofVirtual().start {
                try {
                    ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec())
                } catch (t: Throwable) {
                    failure.set(t)
                }
            }
        vt.join()
        assertIs<IllegalStateException>(failure.get())
    }

    @Test
    fun `installWriteAllowlist closes FDs cleanly when create addRule or restrictSelf fail`(
        @TempDir tempDir: Path,
    ) {
        val dir = Files.createDirectory(tempDir.resolve("dir"))
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 8 })

        val (createErrEngine, _) = recordingEngine(createErrno = NativeConstants.ENOSYS)
        LinuxNative.setEngine(createErrEngine)
        assertFailsWith<UnsupportedKernelFeatureException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec(writablePaths = setOf(dir)))
        }

        val (addErrEngine, addRecorded) = recordingEngine(addRuleErrno = NativeConstants.EPERM)
        LinuxNative.setEngine(addErrEngine)
        assertFailsWith<IllegalStateException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec(writablePaths = setOf(dir)))
        }
        assertEquals(listOf(FileDescriptorRole.OPath, FileDescriptorRole.Ruleset), addRecorded.closedFdRoles)

        val (restrictErrEngine, restrictRecorded) = recordingEngine(restrictErrno = NativeConstants.EPERM)
        LinuxNative.setEngine(restrictErrEngine)
        assertFailsWith<IllegalStateException> {
            ProcessLockdown.installWriteAllowlist(ProcessLockdown.WriteAllowlistSpec(writablePaths = setOf(dir)))
        }
        assertEquals(listOf(FileDescriptorRole.OPath, FileDescriptorRole.Ruleset), restrictRecorded.closedFdRoles)
    }

    private fun recordingEngine(
        createErrno: Int? = null,
        addRuleErrno: Int? = null,
        restrictErrno: Int? = null,
    ): Pair<MockNativeEngine, RecordedAllowlistCalls> {
        val calls = RecordedAllowlistCalls()
        var nextFd = 50L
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
                            calls.createdFsMasks.add(attr.getHandledAccessFs())
                            calls.createdNetMasks.add(attr.getHandledAccessNet())
                            if (createErrno != null) {
                                LinuxNative.SyscallResult.Error(createErrno, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition()
                            }
                        }
                        NativeConstants.LANDLOCK_ADD_RULE_NR -> {
                            val attr = LandlockPathBeneathAttrSegment((a3 as NativeArg.MemoryArg).value.unwrap)
                            calls.addedRuleMasks.add(attr.getAllowedAccess())
                            if (addRuleErrno != null) {
                                LinuxNative.SyscallResult.Error(addRuleErrno, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> {
                            calls.restrictFlags.add((a2 as NativeArg.LongArg).value)
                            if (restrictErrno != null) {
                                LinuxNative.SyscallResult.Error(restrictErrno, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }
            }
        val fdToMode = mutableMapOf<Int, Int>()
        engine.fileSystem.onOpen = { pathSeg, _, _ ->
            val fd = nextFd++.toInt()
            val path = Path.of(pathSeg.readString(0L))
            fdToMode[fd] = if (Files.isDirectory(path)) NativeConstants.S_IFDIR else NativeConstants.S_IFREG
            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(fd.toLong()).testAcquisition()
        }
        engine.fileSystem.onFstat = { fd, buf ->
            val mode = fdToMode[fd.value] ?: NativeConstants.S_IFREG
            buf.writeInt(Layouts.STAT_MODE_OFFSET, mode)
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, fd.value.toLong())
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.fileSystem.onClose = { fd ->
            calls.closedFdRoles.add(fd.role)
            LinuxNative.SyscallResult.Success(0L)
        }
        return engine to calls
    }

    private companion object {
        const val LANDLOCK_RESTRICT_SELF_TSYNC: Long = 1L shl 3
    }
}
