package dev.mazewall.landlock

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.enforcer.api.MockNativeNetworking
import dev.mazewall.enforcer.api.MockNativeProcess
import dev.mazewall.enforcer.api.MockPlatformProvider
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.memory.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.*

internal open class SupportedLandlockMock(
    fileSystem: MockNativeFileSystem = MockNativeFileSystem(),
    networking: MockNativeNetworking = MockNativeNetworking(),
    process: MockNativeProcess = MockNativeProcess(),
    memory: MockNativeMemory = MockNativeMemory(),
) : MockNativeEngine(fileSystem, networking, process, memory) {
    init {
        if (fileSystem.onFstat == null) {
            fileSystem.onFstat = { _, buf ->
                buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
                buf.writeLong(dev.mazewall.ffi.Layouts.STAT_DEV_OFFSET, 1L)
                buf.writeLong(dev.mazewall.ffi.Layouts.STAT_INO_OFFSET, 1L)
                LinuxNative.SyscallResult.Success(0L)
            }
        }
    }

    override fun syscall(
        nr: Long,
        a1: dev.mazewall.platform.syscall.NativeArg,
        a2: dev.mazewall.platform.syscall.NativeArg,
        a3: dev.mazewall.platform.syscall.NativeArg,
        a4: dev.mazewall.platform.syscall.NativeArg,
        a5: dev.mazewall.platform.syscall.NativeArg,
        a6: dev.mazewall.platform.syscall.NativeArg,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
            a3 is dev.mazewall.platform.syscall.NativeArg.LongArg &&
            a3.value == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_VERSION
        ) {
            return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(5)
        }
        if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
            return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42).testAcquisition()
        }
        return super.syscall(nr, a1, a2, a3, a4, a5, a6)
    }
}

@dev.mazewall.platform.lifecycle.GuardProcessDescriptors
class LandlockFailureModeTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        System.clearProperty("dev.mazewall.fallback")
    }

    @Test
    fun `test handleUnsupportedLandlock with WARN_AND_BYPASS`() {
        System.setProperty("dev.mazewall.fallback", "WARN_AND_BYPASS")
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
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR) {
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
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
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
                dev.mazewall.enforcer.api.Platform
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
        System.setProperty("dev.mazewall.fallback", "WARN_AND_BYPASS")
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
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
                    restrictFlags += (a2 as dev.mazewall.platform.syscall.NativeArg.LongArg).value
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
                    flags: dev.mazewall.platform.lifecycle.OpenFlags,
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
                    a1: dev.mazewall.platform.syscall.NativeArg,
                    a2: dev.mazewall.platform.syscall.NativeArg,
                    a3: dev.mazewall.platform.syscall.NativeArg,
                    a4: dev.mazewall.platform.syscall.NativeArg,
                    a5: dev.mazewall.platform.syscall.NativeArg,
                    a6: dev.mazewall.platform.syscall.NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR &&
                        a3 is dev.mazewall.platform.syscall.NativeArg.MemoryArg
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
            System.setProperty("dev.mazewall.fallback", mode)
            val openFailure = assertFailsWith<IllegalStateException> { userRule(openErrno = dev.mazewall.ffi.NativeConstants.EACCES) }
            assertTrue(openFailure.message.orEmpty().contains("errno ${dev.mazewall.ffi.NativeConstants.EACCES}"), mode)
            val addFailure = assertFailsWith<IllegalStateException> { userRule(addErrno = dev.mazewall.ffi.NativeConstants.EPERM) }
            assertTrue(addFailure.message.orEmpty().contains("errno ${dev.mazewall.ffi.NativeConstants.EPERM}"), mode)
            val symlinkFailure = assertFailsWith<IllegalStateException> { userRule(addErrno = dev.mazewall.ffi.NativeConstants.EINVAL) }
            assertTrue(symlinkFailure.message.orEmpty().contains("errno ${dev.mazewall.ffi.NativeConstants.EINVAL}"), mode)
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
                    a1: dev.mazewall.platform.syscall.NativeArg,
                    a2: dev.mazewall.platform.syscall.NativeArg,
                    a3: dev.mazewall.platform.syscall.NativeArg,
                    a4: dev.mazewall.platform.syscall.NativeArg,
                    a5: dev.mazewall.platform.syscall.NativeArg,
                    a6: dev.mazewall.platform.syscall.NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (addErrno != null && nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR) {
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
                    flags: dev.mazewall.platform.lifecycle.OpenFlags,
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
                dev.mazewall.enforcer.api.Platform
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

        System.setProperty("dev.mazewall.fallback", behavior.name)
        if (behavior == Platform.FallbackBehavior.FAIL) {
            assertFailsWith<dev.mazewall.enforcer.api.UnsupportedKernelFeatureException> {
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

        System.setProperty("dev.mazewall.fallback", "SILENT_BYPASS")
        // Request policy requiring ABI v2 (rename)
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead("/tmp")
            .allow(dev.mazewall.platform.syscall.Syscall.RENAME)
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

        System.setProperty("dev.mazewall.fallback", "SILENT_BYPASS")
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
        System.setProperty("dev.mazewall.fallback", "FAIL")
        val ex = assertFailsWith<UnsupportedKernelFeatureException> {
            Landlock.handleUnsupportedLandlock()
        }
        assertTrue(ex.message!!.contains("Landlock is not supported on this kernel"))
        assertTrue(ex.message!!.contains("Linux kernel 5.13+"))
    }
}
