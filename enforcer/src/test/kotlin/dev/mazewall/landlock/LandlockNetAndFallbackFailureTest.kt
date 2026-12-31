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

@dev.mazewall.platform.lifecycle.GuardProcessDescriptors
class LandlockNetAndFallbackFailureTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        System.clearProperty("dev.mazewall.fallback")
    }

    enum class LandlockSyscallOp(
        val label: String,
        val syscallNr: Long,
        val expectedPrefix: String,
    ) {
        CREATE_RULESET("createRuleset", dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR, "landlock_create_ruleset"),
        ADD_RULE("addRuleToRuleset", dev.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR, "landlock_add_rule"),
        ENFORCE_RULESET("enforceRuleset", dev.mazewall.ffi.NativeConstants.LANDLOCK_RESTRICT_SELF_NR, "landlock_restrict_self"),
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
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val matchesCreate = case.op == LandlockSyscallOp.CREATE_RULESET &&
                    nr == case.op.syscallNr &&
                    a1 is dev.mazewall.platform.syscall.NativeArg.MemoryArg &&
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
                dev.mazewall.ffi.NativeConstants.ENOSYS to "ENOSYS",
                dev.mazewall.ffi.NativeConstants.EOPNOTSUPP to "EOPNOTSUPP",
                dev.mazewall.ffi.NativeConstants.ENOPKG to "ENOPKG",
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
                    flags: dev.mazewall.platform.lifecycle.OpenFlags,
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
        assertTrue((firstFlags and dev.mazewall.ffi.NativeConstants.O_PATH) != 0, "First call must contain O_PATH")
        assertTrue((firstFlags and dev.mazewall.ffi.NativeConstants.O_CLOEXEC) != 0, "First call must contain O_CLOEXEC")
        assertTrue((firstFlags and dev.mazewall.ffi.NativeConstants.O_NOFOLLOW) != 0, "First call must contain O_NOFOLLOW")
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
                    flags: dev.mazewall.platform.lifecycle.OpenFlags,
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
            .block(dev.mazewall.platform.syscall.Syscall.BIND, dev.mazewall.platform.syscall.Syscall.CONNECT)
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
            .block(dev.mazewall.platform.syscall.Syscall.BIND, dev.mazewall.platform.syscall.Syscall.CONNECT)
            .build()
        assertEquals(fullNetMask, Landlock.getNetAccessMask(4, policyBlockBoth.definition))

        // Scenario B: blocks only BIND
        val policyBlockBind = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(dev.mazewall.platform.syscall.Syscall.BIND)
            .build()
        assertEquals(Landlock.LANDLOCK_ACCESS_NET_BIND_TCP, Landlock.getNetAccessMask(4, policyBlockBind.definition))

        // Scenario C: blocks only CONNECT
        val policyBlockConnect = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .block(dev.mazewall.platform.syscall.Syscall.CONNECT)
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
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR && a1 is NativeArg.MemoryArg && a1.value != ManagedSegment.NULL) {
                    rulesetCreatedCount++
                    val attr = LandlockRulesetAttrSegment.of(a1.value)
                    createdMasks.add(attr.getHandledAccessFs() to attr.getHandledAccessNet())
                    return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42L).testAcquisition()
                }
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_ADD_RULE_NR &&
                    a2 is NativeArg.LongArg &&
                    a2.value == dev.mazewall.ffi.NativeConstants.LANDLOCK_RULE_NET_PORT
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
                        LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(dev.mazewall.ffi.NativeConstants.ENOENT, -1)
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
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == dev.mazewall.ffi.NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
                    a1 is dev.mazewall.platform.syscall.NativeArg.MemoryArg &&
                    a1.value != ManagedSegment.NULL &&
                    a2 is dev.mazewall.platform.syscall.NativeArg.LongArg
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
        assertEquals(dev.mazewall.ffi.Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE, observedSizes[0])
        assertEquals(dev.mazewall.ffi.Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE, observedSizes[1])
        assertEquals(dev.mazewall.ffi.Layouts.LANDLOCK_RULESET_ATTR_SIZE, observedSizes[2])

        assertEquals(Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP, observedNetMasks[1])
    }
}
