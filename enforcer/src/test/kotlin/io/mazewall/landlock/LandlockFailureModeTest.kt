package io.mazewall.landlock

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeFileSystem
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.enforcer.api.MockNativeNetworking
import io.mazewall.enforcer.api.MockNativeProcess
import io.mazewall.enforcer.api.MockPlatformProvider
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.memory.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.SandboxedPath
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.lifecycle.testAcquisition
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.*

@io.mazewall.platform.lifecycle.GuardProcessDescriptors
class LandlockFailureModeTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        System.clearProperty("io.mazewall.fallback")
    }

    private open class SupportedLandlockMock(
        fileSystem: MockNativeFileSystem = MockNativeFileSystem(),
        networking: MockNativeNetworking = MockNativeNetworking(),
        process: MockNativeProcess = MockNativeProcess(),
        memory: MockNativeMemory = MockNativeMemory(),
    ) : MockNativeEngine(fileSystem, networking, process, memory) {
        init {
            if (fileSystem.onFstat == null) {
                fileSystem.onFstat = { _, buf ->
                    buf.writeInt(io.mazewall.ffi.Layouts.STAT_MODE_OFFSET, io.mazewall.ffi.NativeConstants.S_IFREG)
                    buf.writeLong(io.mazewall.ffi.Layouts.STAT_DEV_OFFSET, 1L)
                    buf.writeLong(io.mazewall.ffi.Layouts.STAT_INO_OFFSET, 1L)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }

        override fun syscall(
            nr: Long,
            a1: io.mazewall.platform.syscall.NativeArg,
            a2: io.mazewall.platform.syscall.NativeArg,
            a3: io.mazewall.platform.syscall.NativeArg,
            a4: io.mazewall.platform.syscall.NativeArg,
            a5: io.mazewall.platform.syscall.NativeArg,
            a6: io.mazewall.platform.syscall.NativeArg,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
                a3 is io.mazewall.platform.syscall.NativeArg.LongArg &&
                a3.value == io.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_VERSION
            ) {
                return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(5)
            }
            if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42).testAcquisition()
            }
            return super.syscall(nr, a1, a2, a3, a4, a5, a6)
        }
    }

    @Test
    fun `test handleUnsupportedLandlock with WARN_AND_BYPASS`() {
        System.setProperty("io.mazewall.fallback", "WARN_AND_BYPASS")
        assertDoesNotThrow { Landlock.handleUnsupportedLandlock() }
    }

    @Test
    fun `required runtime classpath open denial rejects installation`() {
        val mock = SupportedLandlockMock()
        mock.fileSystem.openResult = LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(13, -1) // EACCES
        LinuxNative.setEngine(mock)

        val failure = assertFailsWith<IllegalStateException> {
        NativeArena.ofConfined().use { nativeArena ->
            with(nativeArena) {
                Landlock.addJvmClasspathRules(
                    LandlockRuleset<RulesetState.Building>(
                        TestFileDescriptors
                    .replace<FileDescriptorRole.Ruleset>(42),
                    ),
                        0L,
                )
            }
        }
        }
        assertTrue(failure.message!!.contains("errno 13"))
    }

    @Test
    fun `required runtime classpath rule denial rejects installation`() {
        val mock = object : SupportedLandlockMock() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR) {
                    return LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(1, -1) // EPERM
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        mock.fileSystem.openResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
        LinuxNative.setEngine(mock)

        val failure = assertFailsWith<IllegalStateException> {
        NativeArena.ofConfined().use { nativeArena ->
            with(nativeArena) {
                Landlock.addJvmClasspathRules(
                    LandlockRuleset<RulesetState.Building>(
                        TestFileDescriptors
                    .replace<FileDescriptorRole.Ruleset>(42),
                    ),
                        0L,
                )
            }
        }
        }
        assertTrue(failure.message!!.contains("errno 1"))
    }

    @Test
    fun `test restrictSelf failure`() {
        val mock = object : SupportedLandlockMock() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
                    return LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(1, -1) // EPERM
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        LinuxNative.setEngine(mock)

        val session = LandlockSession(
            ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .build()
            .definition,
        )
        org.junit.jupiter.api.Assumptions
            .assumeTrue(
                io.mazewall.enforcer.api.Platform
                .isSupported(),
            )
        assertFailsWith<IllegalStateException> {
            session.applyRuleset()
        }
    }

    @Test
    fun `test LandlockSession process-wide supported`() {
        val mockPlatform = MockPlatformProvider()
        mockPlatform.mockLandlockAbiVersion = 8
        Platform.setProvider(mockPlatform)

        val mockEngine = SupportedLandlockMock()
        LinuxNative.setEngine(mockEngine)

        val session = LandlockSession(
            ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .build()
            .definition,
            processWide = true,
        )
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            session.applyRuleset()
        }
    }

    @Test
    fun `test LandlockSession process-wide unsupported`() {
        val mockPlatform = MockPlatformProvider()
        mockPlatform.mockLandlockAbiVersion = 5
        Platform.setProvider(mockPlatform)

        val mockEngine = SupportedLandlockMock()
        LinuxNative.setEngine(mockEngine)

        // Should log warning and continue with thread-scoped
        System.setProperty("io.mazewall.fallback", "WARN_AND_BYPASS")
        val session = LandlockSession(
            ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .build()
            .definition,
            processWide = true,
        )
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            session.applyRuleset()
        }
    }

    @Test
    fun `restrictSelf uses TSYNC only for process-wide containment`() {
        val restrictFlags = mutableListOf<Long>()
        val mock = object : SupportedLandlockMock() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
                    restrictFlags += (a2 as io.mazewall.platform.syscall.NativeArg.LongArg).value
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        LinuxNative.setEngine(mock)

        LandlockLifecycle
            .RulesAdded(
            LandlockRuleset<RulesetState.Building>(
                TestFileDescriptors
            .replace<FileDescriptorRole.Ruleset>(10),
            ),
        ).restrictSelf()
        LandlockLifecycle
            .RulesAdded(
            LandlockRuleset<RulesetState.Building>(
                TestFileDescriptors
            .replace<FileDescriptorRole.Ruleset>(10),
            ),
        ).restrictSelf(false)
        LandlockLifecycle
            .RulesAdded(
            LandlockRuleset<RulesetState.Building>(
                TestFileDescriptors
            .replace<FileDescriptorRole.Ruleset>(10),
            ),
        ).restrictSelf(true)

        assertEquals(
            listOf(0L, 0L, 1L shl 3),
            restrictFlags,
        )
    }

    @Test
    fun `test calculateFinalAccess branches`() {
        val mock = SupportedLandlockMock()
        mock.fileSystem.openResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
        LinuxNative.setEngine(mock)

        // Branch: isFallback = true
        // handleInitialOpenFailure returns true if errno is 2 (ENOENT)
        val attemptedPaths = mutableListOf<String>()
        val openedPaths = mutableListOf<String>()
        val mockFallback = SupportedLandlockMock(
            fileSystem = object : MockNativeFileSystem() {
                override fun open(
                    path: ManagedSegment,
                    flags: io.mazewall.platform.lifecycle.OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val pathStr = path.readString(0L)
                    attemptedPaths += pathStr
                    return if (pathStr == "/nonexistent/file") {
                        LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(2, -1)
                    } else {
                        openedPaths += pathStr
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
                    }
                }
            },
        )
        LinuxNative.setEngine(mockFallback)
        // Missing write grant must fail closed instead of escalating to parent directory
        val session1 = LandlockSession(
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsWrite(SandboxedPath.of("/nonexistent/file", true))
                .build()
                .definition,
            native = mockFallback,
            capabilities = KernelFeatureSnapshot(
                matrix = KernelFeatureMatrix(true, true, false, 5, false),
                landlockCapability = KernelCapability.Available(5),
            ),
        )
        val escalated = assertFailsWith<IllegalStateException> { session1.applyRuleset() }
        assertTrue(escalated.message.orEmpty().contains("Refusing to escalate"))
        assertTrue("/nonexistent/file" in attemptedPaths, "Expected initial open attempt for /nonexistent/file")
        assertTrue("/nonexistent" !in openedPaths, "Must NOT fall back to parent directory /nonexistent, got: $openedPaths")

        val readOpenedPaths = mutableListOf<String>()
        mock.fileSystem.onOpen = { path, _, _ ->
            readOpenedPaths += path.readString(0L)
            mock.fileSystem.openResult
        }
        val tempFile = java.io.File.createTempFile("landlock-test", "txt")
        try {
            val session2 = LandlockSession(
                WorkerPolicyBuilder
                    .denyList()
                    .denyExecutableMappings()
                    .allowFsRead(tempFile.absolutePath)
                    .build()
                    .definition,
                native = mock,
                capabilities = KernelFeatureSnapshot(
                    matrix = KernelFeatureMatrix(true, true, false, 5, false),
                    landlockCapability = KernelCapability.Available(5),
                ),
            )
            session2.applyRuleset()
            assertTrue(tempFile.absolutePath in readOpenedPaths, "Expected open for ${tempFile.absolutePath}, got: $readOpenedPaths")
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun `existing file write grant omits directory-only rights`() {
        val file = java.io.File.createTempFile("landlock-file-grant", ".txt")
        val masks = mutableListOf<Long>()
        val mock =
            object : SupportedLandlockMock() {
                override fun syscall(
                    nr: Long,
                    a1: io.mazewall.platform.syscall.NativeArg,
                    a2: io.mazewall.platform.syscall.NativeArg,
                    a3: io.mazewall.platform.syscall.NativeArg,
                    a4: io.mazewall.platform.syscall.NativeArg,
                    a5: io.mazewall.platform.syscall.NativeArg,
                    a6: io.mazewall.platform.syscall.NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR &&
                        a3 is io.mazewall.platform.syscall.NativeArg.MemoryArg
                    ) {
                        masks.add(a3.value.readLong(0))
                        return LinuxNative.SyscallResult.Success(0)
                    }
                    return super.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
            }
        mock.fileSystem.openResult =
            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
        LinuxNative.setEngine(mock)
        try {
            val policy =
                WorkerPolicyBuilder
                    .denyList()
                    .denyExecutableMappings()
                    .allowFsWrite(file.absolutePath)
                    .build()
                    .definition
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    Landlock.applyUserRules(
                        LandlockRuleset(
                            TestFileDescriptors.replace<FileDescriptorRole.Ruleset>(42),
                            mock,
                        ),
                        policy,
                        5,
                        Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR,
                    )
                }
            }
            val write = masks.single { it and Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE != 0L }
            val fileRights = Landlock.LANDLOCK_ACCESS_FS_WRITE_FILE or Landlock.LANDLOCK_ACCESS_FS_TRUNCATE
            assertEquals(fileRights, write)
        } finally {
            file.delete()
        }
    }

    @Test
    fun `user path open and add failures reject under every fallback`() {
        for (mode in listOf("FAIL", "WARN_AND_BYPASS", "SILENT_BYPASS")) {
            System.setProperty("io.mazewall.fallback", mode)
            val openFailure = assertFailsWith<IllegalStateException> { userRule(openErrno = io.mazewall.ffi.NativeConstants.EACCES) }
            assertTrue(openFailure.message.orEmpty().contains("errno ${io.mazewall.ffi.NativeConstants.EACCES}"), mode)
            val addFailure = assertFailsWith<IllegalStateException> { userRule(addErrno = io.mazewall.ffi.NativeConstants.EPERM) }
            assertTrue(addFailure.message.orEmpty().contains("errno ${io.mazewall.ffi.NativeConstants.EPERM}"), mode)
            val symlinkFailure = assertFailsWith<IllegalStateException> { userRule(addErrno = io.mazewall.ffi.NativeConstants.EINVAL) }
            assertTrue(symlinkFailure.message.orEmpty().contains("errno ${io.mazewall.ffi.NativeConstants.EINVAL}"), mode)
        }
    }

    private fun userRule(
        openErrno: Int? = null,
        addErrno: Int? = null,
    ) {
        val mock =
            object : SupportedLandlockMock() {
                override fun syscall(
                    nr: Long,
                    a1: io.mazewall.platform.syscall.NativeArg,
                    a2: io.mazewall.platform.syscall.NativeArg,
                    a3: io.mazewall.platform.syscall.NativeArg,
                    a4: io.mazewall.platform.syscall.NativeArg,
                    a5: io.mazewall.platform.syscall.NativeArg,
                    a6: io.mazewall.platform.syscall.NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (addErrno != null && nr == io.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR) {
                        return LinuxNative.SyscallResult.Error(addErrno, -1)
                    }
                    return super.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
            }
        mock.fileSystem.openResult =
            if (openErrno == null) {
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
            } else {
                LinuxNative.SyscallResult.Error(openErrno, -1)
            }
        LinuxNative.setEngine(mock)
        val policy =
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead("/tmp/required-grant")
                .build()
                .definition
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                Landlock.applyUserRules(
                    LandlockRuleset(
                        TestFileDescriptors.replace<FileDescriptorRole.Ruleset>(42),
                        mock,
                    ),
                    policy,
                    3,
                    Landlock.LANDLOCK_ACCESS_FS_READ_FILE,
                )
            }
        }
    }

    @Test
    fun `test handleInitialOpenFailure with deleted file`() {
        val deletedPathAttempts = java.util.concurrent.atomic
            .AtomicInteger(0)
        val mockFallback = SupportedLandlockMock(
            fileSystem = object : MockNativeFileSystem() {
                override fun open(
                    path: ManagedSegment,
                    flags: io.mazewall.platform.lifecycle.OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val pathStr = path.readString(0L)
                    if (pathStr.contains(" (deleted)")) {
                        deletedPathAttempts.incrementAndGet()
                        return LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(2, -1) // ENOENT
                    }
                    return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
                }
            },
        )
        LinuxNative.setEngine(mockFallback)

        // Use allowFsWrite to check deleted check when fallback is possible
        org.junit.jupiter.api.Assumptions
            .assumeTrue(
                io.mazewall.enforcer.api.Platform
                .isSupported(),
            )
        // Missing write grant with (deleted) suffix must also fail closed without parent fallback
        val session = LandlockSession(
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
            .allowFsWrite(SandboxedPath.of("/nonexistent/file (deleted)", true))
            .build()
            .definition,
        )
        assertFailsWith<IllegalStateException> { session.applyRuleset() }

        assertEquals(1, deletedPathAttempts.get(), "Should only attempt to open the deleted file path once, with no fallback to parent directory")
    }

    @ParameterizedTest(name = "test restrictive barrier on unsupported landlock under fallback {0}")
    @EnumSource(Platform.FallbackBehavior::class)
    fun `test restrictive barrier on unsupported landlock across fallback modes`(behavior: Platform.FallbackBehavior) {
        val mockPlatform = MockPlatformProvider()
        mockPlatform.mockLandlockAbiVersion = 0
        Platform.setProvider(mockPlatform)

        System.setProperty("io.mazewall.fallback", behavior.name)
        if (behavior == Platform.FallbackBehavior.FAIL) {
            assertFailsWith<io.mazewall.enforcer.api.UnsupportedKernelFeatureException> {
                Landlock.applyRestrictiveBarrier()
            }
        } else {
            Landlock.applyRestrictiveBarrier()
        }
    }

    @Test
    fun `test validateAbiSupport under fallback SILENT_BYPASS`() {
        val mockPlatform = MockPlatformProvider()
        mockPlatform.mockLandlockAbiVersion = 1
        Platform.setProvider(mockPlatform)

        System.setProperty("io.mazewall.fallback", "SILENT_BYPASS")
        // Request policy requiring ABI v2 (rename)
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead("/tmp")
            .allow(io.mazewall.platform.syscall.Syscall.RENAME)
            .build()
        // Should run and bypass silently without warning or exception
        val accessMask = Landlock.getAccessMask(1, policy.definition)
        assertNotNull(accessMask)
    }

    @Test
    fun `test handleProcessWideUnsupported under fallback SILENT_BYPASS`() {
        val mockPlatform = MockPlatformProvider()
        mockPlatform.mockLandlockAbiVersion = 5
        Platform.setProvider(mockPlatform)

        val mockEngine = SupportedLandlockMock()
        LinuxNative.setEngine(mockEngine)

        System.setProperty("io.mazewall.fallback", "SILENT_BYPASS")
        val session = LandlockSession(
            ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .build()
            .definition,
            processWide = true,
        )
        // Should run and apply thread-scoped silently without warning or exception
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            session.applyRuleset()
        }
    }

    @Test
    fun `test handleUnsupportedLandlock throws UnsupportedKernelFeatureException under fallback FAIL`() {
        System.setProperty("io.mazewall.fallback", "FAIL")
        val ex = assertFailsWith<UnsupportedKernelFeatureException> {
            Landlock.handleUnsupportedLandlock()
        }
        assertTrue(ex.message!!.contains("Landlock is not supported on this kernel"))
        assertTrue(ex.message!!.contains("Linux kernel 5.13+"))
    }

    enum class LandlockSyscallOp(
        val label: String,
        val syscallNr: Long,
        val expectedPrefix: String,
    ) {
        CREATE_RULESET("createRuleset", io.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR, "landlock_create_ruleset"),
        ADD_RULE("addRuleToRuleset", io.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR, "landlock_add_rule"),
        ENFORCE_RULESET("enforceRuleset", io.mazewall.ffi.NativeConstants.LANDLOCK_RESTRICT_SELF_NR, "landlock_restrict_self"),
    }

    data class UnsupportedErrnoCase(
        val op: LandlockSyscallOp,
        val errno: Int,
        val errnoName: String,
    ) {
        override fun toString(): String = "${op.label} on $errnoName"
    }

    @ParameterizedTest(name = "test {0} throws UnsupportedKernelFeatureException")
    @MethodSource("unsupportedErrnoCases")
    fun `test landlock syscalls throw UnsupportedKernelFeatureException on unsupported errnos`(case: UnsupportedErrnoCase) {
        val mock = object : SupportedLandlockMock() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val matchesCreate = case.op == LandlockSyscallOp.CREATE_RULESET &&
                    nr == case.op.syscallNr &&
                    a1 is io.mazewall.platform.syscall.NativeArg.MemoryArg &&
                    a1.value != ManagedSegment.NULL
                val matchesOther = case.op != LandlockSyscallOp.CREATE_RULESET && nr == case.op.syscallNr
                if (matchesCreate || matchesOther) {
                    return LinuxNative.SyscallResult.Error(case.errno, -1)
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        if (case.op == LandlockSyscallOp.ADD_RULE) {
            mock.fileSystem.openResult = LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
        }
        LinuxNative.setEngine(mock)

        val ex = assertFailsWith<UnsupportedKernelFeatureException> {
            when (case.op) {
                LandlockSyscallOp.CREATE_RULESET -> NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        Landlock.createRuleset(15L, 1)
                    }
                }
                LandlockSyscallOp.ENFORCE_RULESET -> {
                    val ruleset = LandlockRuleset<RulesetState.Building>(TestFileDescriptors.replace(42))
                    Landlock.enforceRuleset(ruleset, false)
                }
                LandlockSyscallOp.ADD_RULE -> NativeArena.ofConfined().use { arena ->
                    val ruleset = LandlockRuleset<RulesetState.Building>(TestFileDescriptors.replace(42))
                    with(arena) {
                        Landlock.addJvmClasspathRules(ruleset, 0L)
                    }
                }
            }
        }
        assertTrue(ex.message!!.contains("${case.op.expectedPrefix} failed with ${case.errnoName}"))
        assertTrue(ex.message!!.contains("requires Linux kernel 5.13+"))
    }

    companion object {
        @JvmStatic
        fun unsupportedErrnoCases(): Stream<UnsupportedErrnoCase> {
            val errnos = listOf(
                io.mazewall.ffi.NativeConstants.ENOSYS to "ENOSYS",
                io.mazewall.ffi.NativeConstants.EOPNOTSUPP to "EOPNOTSUPP",
                io.mazewall.ffi.NativeConstants.ENOPKG to "ENOPKG",
            )
            return LandlockSyscallOp.entries.stream().flatMap { op ->
                errnos.stream().map { (errno, name) -> UnsupportedErrnoCase(op, errno, name) }
            }
        }
    }

    @Test
    fun `missing write grant never falls back to parent directory`() {
        val observedFlags = mutableListOf<Pair<String, Int>>()
        val mockFallback = SupportedLandlockMock(
            fileSystem = object : MockNativeFileSystem() {
                override fun open(
                    path: ManagedSegment,
                    flags: io.mazewall.platform.lifecycle.OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val pathStr = path.readString(0L)
                    if (pathStr == "/nonexistent/file" || pathStr == "/nonexistent") {
                        observedFlags.add(pathStr to flags.value)
                        return LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(2, -1)
                    }
                    return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
                }
            },
        )
        LinuxNative.setEngine(mockFallback)

        val session = LandlockSession(
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsWrite(SandboxedPath.of("/nonexistent/file", true))
                .build()
                .definition,
        )
        assertFailsWith<IllegalStateException> { session.applyRuleset() }

        // Exactly one open call: target itself with O_PATH | O_CLOEXEC | O_NOFOLLOW, never parent
        assertEquals(1, observedFlags.size)
        val (firstPath, firstFlags) = observedFlags[0]
        assertEquals("/nonexistent/file", firstPath)
        assertTrue((firstFlags and io.mazewall.ffi.NativeConstants.O_PATH) != 0, "First call must contain O_PATH")
        assertTrue((firstFlags and io.mazewall.ffi.NativeConstants.O_CLOEXEC) != 0, "First call must contain O_CLOEXEC")
        assertTrue((firstFlags and io.mazewall.ffi.NativeConstants.O_NOFOLLOW) != 0, "First call must contain O_NOFOLLOW")
    }

    @Test
    fun `addJvmClasspathRules ignores blank and whitespace-only entries`() {
        val openedPaths = mutableListOf<String>()
        val mock = SupportedLandlockMock()
        mock.fileSystem.onOpen = { path, _, _ ->
            openedPaths.add(path.readString(0L))
            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
        }
        LinuxNative.setEngine(mock)
        val previous = System.getProperty("java.class.path")
        val sep = java.io.File.pathSeparator
        try {
            System.setProperty("java.class.path", "$sep   $sep\t$sep")
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    Landlock.addJvmClasspathRules(
                        LandlockRuleset(TestFileDescriptors.replace<FileDescriptorRole.Ruleset>(42), mock),
                        Landlock.LANDLOCK_ACCESS_FS_READ_FILE,
                    )
                }
            }
            val javaHome = System.getProperty("java.home")
            assertEquals(listOfNotNull(javaHome), openedPaths)
        } finally {
            if (previous != null) System.setProperty("java.class.path", previous) else System.clearProperty("java.class.path")
        }
    }

    @Test
    fun `test read only non existent file does not fallback`() {
        val observedFlags = mutableListOf<Pair<String, Int>>()
        val mockFallback = SupportedLandlockMock(
            fileSystem = object : MockNativeFileSystem() {
                override fun open(
                    path: ManagedSegment,
                    flags: io.mazewall.platform.lifecycle.OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val pathStr = path.readString(0L)
                    if (pathStr == "/nonexistent/file" || pathStr == "/nonexistent") {
                        observedFlags.add(pathStr to flags.value)
                    }
                    if (pathStr == "/nonexistent/file") {
                        return LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(2, -1)
                    }
                    return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
                }
            },
        )
        LinuxNative.setEngine(mockFallback)

        val session = LandlockSession(
            WorkerPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .allowFsRead(SandboxedPath.of("/nonexistent/file", true))
                .build()
                .definition,
        )
        session.applyRuleset()

        // Check that only one open call was made (to the non-existent file itself, no parent directory fallback)
        assertEquals(1, observedFlags.size)
        assertEquals("/nonexistent/file", observedFlags[0].first)
    }

    @Test
    fun `test net access mask calculation for ABI versions`() {
        // ABI < 4
        assertEquals(0L, Landlock.getFullNetAccessMask(3))
        val policyWithBlocks = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(io.mazewall.platform.syscall.Syscall.BIND, io.mazewall.platform.syscall.Syscall.CONNECT)
            .build()
        assertEquals(0L, Landlock.getNetAccessMask(3, policyWithBlocks.definition))

        // ABI >= 4 (getFullNetAccessMask)
        val fullNetMask = Landlock.LANDLOCK_ACCESS_NET_BIND_TCP or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP
        assertEquals(fullNetMask, Landlock.getFullNetAccessMask(4))

        // ABI >= 4 (getNetAccessMask)
        // Scenario A: blocks both BIND and CONNECT
        val policyBlockBoth = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(io.mazewall.platform.syscall.Syscall.BIND, io.mazewall.platform.syscall.Syscall.CONNECT)
            .build()
        assertEquals(fullNetMask, Landlock.getNetAccessMask(4, policyBlockBoth.definition))

        // Scenario B: blocks only BIND
        val policyBlockBind = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(io.mazewall.platform.syscall.Syscall.BIND)
            .build()
        assertEquals(Landlock.LANDLOCK_ACCESS_NET_BIND_TCP, Landlock.getNetAccessMask(4, policyBlockBind.definition))

        // Scenario C: blocks only CONNECT
        val policyBlockConnect = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(io.mazewall.platform.syscall.Syscall.CONNECT)
            .build()
        assertEquals(Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP, Landlock.getNetAccessMask(4, policyBlockConnect.definition))

        // Scenario D: blocks neither and TcpPortPolicy is Unrestricted
        val policyBlockNone = ProcessPolicyBuilder.denyList().denyExecutableMappings().build()
        assertEquals(0L, Landlock.getNetAccessMask(4, policyBlockNone.definition))

        // Scenario E: allows CONNECT/BIND syscalls with explicit TcpPortPolicy restrictions
        val policyConnectPorts = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowTcpConnectPorts(443)
            .build()
        assertEquals(Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP, Landlock.getNetAccessMask(4, policyConnectPorts.definition))
        assertEquals(0L, Landlock.getNetAccessMask(3, policyConnectPorts.definition))

        val policyBindDenyAll = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .tcpBindPolicy(TcpPortPolicy.DENY_ALL)
            .build()
        assertEquals(Landlock.LANDLOCK_ACCESS_NET_BIND_TCP, Landlock.getNetAccessMask(4, policyBindDenyAll.definition))
    }

    @Test
    fun `test TCP-only policy ABI below 4 handling and ABI 4 net port rule installation`() {
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowTcpConnectPorts(0, 443)
            .allowTcpBindPorts(8080)
            .build()
        var rulesetCreatedCount = 0
        val createdMasks = mutableListOf<Pair<Long, Long>>()
        val pathRulePaths = mutableListOf<String>()
        val netPortRules = mutableListOf<Pair<Long, Long>>()

        val mock = object : SupportedLandlockMock(
            fileSystem = object : MockNativeFileSystem() {
                override fun open(
                    path: ManagedSegment,
                    flags: OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    pathRulePaths.add(path.readString(0L))
                    return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(101L).testAcquisition()
                }
            },
        ) {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR && a1 is NativeArg.MemoryArg && a1.value != ManagedSegment.NULL) {
                    rulesetCreatedCount++
                    val attr = LandlockRulesetAttrSegment.of(a1.value)
                    createdMasks.add(attr.getHandledAccessFs() to attr.getHandledAccessNet())
                    return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42L).testAcquisition()
                }
                if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR &&
                    a2 is NativeArg.LongArg &&
                    a2.value == io.mazewall.ffi.NativeConstants.LANDLOCK_RULE_NET_PORT
                        .toLong() &&
                    a3 is NativeArg.MemoryArg &&
                    a3.value != ManagedSegment.NULL
                ) {
                    val netAttr = LandlockNetPortAttrSegment(a3.value.unwrap)
                    netPortRules.add(netAttr.getPort() to netAttr.getAllowedAccess())
                    return LinuxNative.SyscallResult.Success(0L)
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        val abi3Snapshot = KernelFeatureSnapshot(
            matrix = KernelFeatureMatrix(true, true, false, 3, false),
            landlockCapability = KernelCapability.Available(3),
        )
        assertIs<LandlockApplyResult.Rejected>(
            Landlock.tryApplyRuleset(policy.definition, false, Platform.FallbackBehavior.FAIL, mock, abi3Snapshot),
        )
        assertEquals(0, rulesetCreatedCount)

        val abi4Snapshot = KernelFeatureSnapshot(
            matrix = KernelFeatureMatrix(true, true, false, 4, false),
            landlockCapability = KernelCapability.Available(4),
        )
        val applied = Landlock.tryApplyRuleset(policy.definition, false, Platform.FallbackBehavior.FAIL, mock, abi4Snapshot)
        assertIs<LandlockApplyResult.Applied>(applied)
        assertEquals(listOf(0L to (Landlock.LANDLOCK_ACCESS_NET_BIND_TCP or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP)), createdMasks)
        assertEquals(emptyList<String>(), pathRulePaths)
        assertEquals(
            listOf(
                0L to Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP,
                443L to Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP,
                8080L to Landlock.LANDLOCK_ACCESS_NET_BIND_TCP,
            ),
            netPortRules,
        )
    }

    @ParameterizedTest(name = "TCP port policy on Landlock ABI below 4 honors fallback {0}")
    @EnumSource(Platform.FallbackBehavior::class)
    fun `TCP port policy on Landlock ABI below 4 honors fallback mode`(behavior: Platform.FallbackBehavior) {
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowTcpConnectPorts(443)
            .build()
        val abi3Snapshot =
            KernelFeatureSnapshot(
                matrix = KernelFeatureMatrix(true, true, false, 3, false),
                landlockCapability = KernelCapability.Available(3),
            )
        val outcome = Landlock.tryApplyRuleset(policy.definition, false, behavior, SupportedLandlockMock(), abi3Snapshot)
        if (behavior == Platform.FallbackBehavior.FAIL) {
            assertIs<LandlockApplyResult.Rejected>(outcome)
        } else {
            assertIs<LandlockApplyResult.Bypassed>(outcome)
        }
    }

    @Test
    fun `root-level nonexistent write path never promotes parent fallback to slash`() {
        val openedPaths = mutableListOf<String>()
        val mock = SupportedLandlockMock(
            fileSystem = object : MockNativeFileSystem() {
                override fun open(
                    path: ManagedSegment,
                    flags: OpenFlags,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val p = path.readString(0L)
                    openedPaths.add(p)
                    return if (p == "/root-level-nonexistent.pid") {
                        LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(io.mazewall.ffi.NativeConstants.ENOENT, -1)
                    } else {
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100).testAcquisition()
                    }
                }
            },
        )
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsWrite("/root-level-nonexistent.pid")
            .build()
        assertFailsWith<IllegalStateException> {
            LandlockSession(
                policy.definition,
                native = mock,
                capabilities = KernelFeatureSnapshot(
                    matrix = KernelFeatureMatrix(true, true, false, 5, false),
                    landlockCapability = KernelCapability.Available(5),
                ),
            ).applyRuleset()
        }
        assertTrue("/" !in openedPaths, "Must never fall back to opening '/': $openedPaths")
    }

    @Test
    fun `test createRuleset sizes and network masks`() {
        val observedSizes = mutableListOf<Long>()
        val observedNetMasks = mutableListOf<Long>()

        val mock = object : SupportedLandlockMock() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == io.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
                    a1 is io.mazewall.platform.syscall.NativeArg.MemoryArg &&
                    a1.value != ManagedSegment.NULL &&
                    a2 is io.mazewall.platform.syscall.NativeArg.LongArg
                ) {
                    observedSizes.add(a2.value)
                    val rulesetAttr = LandlockRulesetAttrSegment.of(a1.value)
                    observedNetMasks.add(rulesetAttr.getHandledAccessNet())
                    return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(100L).testAcquisition()
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        }
        LinuxNative.setEngine(mock)

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                // Test ABI 3 (size should be 8L / V1 size, net mask is unused but let's check)
                Landlock.createRuleset(15L, Landlock.LANDLOCK_ACCESS_NET_BIND_TCP, 3).close(mock.fileSystem)

                // Test ABI 4 (size should be 16L / V2 size, net mask should be passed correctly)
                Landlock.createRuleset(15L, Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP, 4).close(mock.fileSystem)

                // ABI 6 adds the scoped field, so the full current struct is valid.
                Landlock.createRuleset(15L, Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP, 6).close(mock.fileSystem)
            }
        }

        assertEquals(3, observedSizes.size)
        assertEquals(io.mazewall.ffi.Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE, observedSizes[0])
        assertEquals(io.mazewall.ffi.Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE, observedSizes[1])
        assertEquals(io.mazewall.ffi.Layouts.LANDLOCK_RULESET_ATTR_SIZE, observedSizes[2])

        assertEquals(Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP, observedNetMasks[1])
    }
}
