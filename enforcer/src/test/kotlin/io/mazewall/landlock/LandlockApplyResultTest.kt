package io.mazewall.landlock

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockPlatformProvider
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.LandlockRulesetAttrSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.unwrap
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.lifecycle.testAcquisition
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import java.nio.file.Path
import kotlin.test.assertContains
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

@io.mazewall.platform.lifecycle.GuardProcessDescriptors
class LandlockApplyResultTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
        System.clearProperty("io.mazewall.fallback")
    }

    @Test
    fun `beginning installation evaluates to a ruleset creation effect without native work`() {
        val transition = LandlockInstall.evaluate(
            LandlockState.Uninitialized,
            LandlockInstallEvent.Begin(abi = 6, filesystemAccess = 15L, networkAccess = 3L),
        )

        assertEquals(LandlockState.CreatingRuleset(6), transition.state)
        assertEquals(
            listOf(LandlockInstallEffect.CreateRuleset(15L, 3L, 6)),
            transition.effects,
        )
    }

    @Test
    fun `ruleset creation evaluates to rule addition before restriction`() {
        val ruleset = LandlockRuleset<RulesetState.Building>(
            TestFileDescriptors
            .replace(42),
        )

        val transition = LandlockInstall.evaluate(
            LandlockState.CreatingRuleset(6),
            LandlockInstallEvent.RulesetCreated(ruleset, abi = 6, policy = null),
        )

        assertEquals(LandlockState.ConfiguringRuleset(ruleset.fd, 6), transition.state)
        assertEquals(
            listOf(LandlockInstallEffect.AddRules(ruleset, abi = 6, policy = null)),
            transition.effects,
        )
    }

    @Test
    fun `successful restriction evaluates to applied and closes the owned ruleset`() {
        val ruleset = LandlockRuleset<RulesetState.Building>(
            TestFileDescriptors
            .replace(42),
        )

        val transition = LandlockInstall.evaluate(
            LandlockState.Enforcing(ruleset.fd),
            LandlockInstallEvent.RestrictionApplied,
        )

        assertEquals(LandlockState.Applied, transition.state)
        assertEquals(listOf(LandlockInstallEffect.CloseFd(ruleset.fd)), transition.effects)
    }

    @Test
    fun `failed restriction retains enforcing phase and closes the owned ruleset`() {
        val ruleset = LandlockRuleset<RulesetState.Building>(
            TestFileDescriptors
            .replace(42),
        )
        val failure = IllegalStateException("landlock_restrict_self failed")

        val transition = LandlockInstall.evaluate(
            LandlockState.Enforcing(ruleset.fd),
            LandlockInstallEvent.Failed(failure),
        )

        val failed = assertIs<LandlockState.Failed>(transition.state)
        assertEquals(LandlockState.Enforcing(ruleset.fd), failed.previous)
        assertEquals(listOf(LandlockInstallEffect.CloseFd(ruleset.fd)), transition.effects)
    }

    @Test
    fun `bypassed evaluates to applied only from uninitialized and refuses phases holding descriptors or failure`() {
        val uninit = LandlockInstall.evaluate(LandlockState.Uninitialized, LandlockInstallEvent.Bypassed)
        assertEquals(LandlockState.Applied, uninit.state)
        assertEquals(emptyList<LandlockInstallEffect>(), uninit.effects)

        val ruleset = LandlockRuleset<RulesetState.Building>(TestFileDescriptors.replace(42))
        assertFailsWith<IllegalArgumentException> {
            LandlockInstall.evaluate(LandlockState.ConfiguringRuleset(ruleset.fd, 6), LandlockInstallEvent.Bypassed)
        }
        assertFailsWith<IllegalArgumentException> {
            LandlockInstall.evaluate(LandlockState.Enforcing(ruleset.fd), LandlockInstallEvent.Bypassed)
        }
        assertFailsWith<IllegalArgumentException> {
            LandlockInstall.evaluate(
                LandlockState.Failed(IllegalStateException("boom"), LandlockState.Enforcing(ruleset.fd)),
                LandlockInstallEvent.Bypassed,
            )
        }
    }

    @Test
    fun `tryCreateRuleset returns Error on ENOSYS without throwing`() {
        LinuxNative.setEngine(object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                    return LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1)
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        })

        NativeArena.ofConfined().use { arena ->
            val result = with(arena) { Landlock.tryCreateRuleset(15L, 1) }
            val error = assertIs<LandlockFdOutcome.Err>(result)
            assertEquals(NativeConstants.ENOSYS, error.errno)
        }
    }

    @Test
    fun `tryEnforceRuleset returns Error on EPERM without throwing`() {
        LinuxNative.setEngine(object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
                    return LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1)
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        })

        val ruleset = LandlockRuleset<RulesetState.Building>(
            TestFileDescriptors
            .replace(42),
        )
        val result = Landlock.tryEnforceRuleset(ruleset, false)
        val error = assertIs<LandlockRestrictOutcome.Err>(result)
        assertEquals(NativeConstants.EPERM, error.errno)
    }

    @Test
    fun `tryEnforceRuleset retries EINTR and accepts already-locked PR_GET_NO_NEW_PRIVS`() {
        var setCalls = 0
        var getCalls = 0
        val mockEngine = MockNativeEngine()
        mockEngine.process.onPrctl = { cmd ->
            when (cmd) {
                is io.mazewall.platform.syscall.PrctlCommand.SetNoNewPrivs -> {
                    setCalls++
                    if (setCalls == 1) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L)
                    } else {
                        LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
                    }
                }
                is io.mazewall.platform.syscall.PrctlCommand.GetNoNewPrivs -> {
                    getCalls++
                    LinuxNative.SyscallResult.Success(1L)
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        LinuxNative.setEngine(mockEngine)

        val ruleset = LandlockRuleset<RulesetState.Building>(TestFileDescriptors.replace(42), mockEngine)
        val result = Landlock.tryEnforceRuleset(ruleset, false)
        assertIs<LandlockRestrictOutcome.Ok>(result)
        assertEquals(2, setCalls)
        assertEquals(1, getCalls)
    }

    @Test
    fun `rules-added lifecycle transition returns restrict-self failure`() {
        LinuxNative.setEngine(object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
                    return LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1)
                }
                return super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        })

        val ruleset = LandlockRuleset<RulesetState.Building>(
            TestFileDescriptors
            .replace(42),
        )
        val result = LandlockLifecycle.RulesAdded(ruleset).tryRestrictSelf()

        val error = assertIs<LandlockRestrictOutcome.Err>(result)
        assertEquals(NativeConstants.EPERM, error.errno)
    }

    @Test
    fun `tryApplyRuleset maps ENOSYS create to Rejected when fallback is FAIL`() {
        System.setProperty("io.mazewall.fallback", "FAIL")
        Platform.setProvider(MockPlatformProvider())
        LinuxNative.setEngine(enosysCreateEngine())

        val result = Landlock.tryApplyRuleset(Policy.PURE_COMPUTE_UNSAFE.definition)
        val rejected = assertIs<LandlockApplyResult.Rejected>(result)
        assertEquals(NativeConstants.ENOSYS, rejected.errno)
    }

    @Test
    fun `orThrow fail-closes Rejected and never treats it as applied`() {
        val rejected = LandlockApplyResult.Rejected("landlock_restrict_self", NativeConstants.EPERM)
        assertFailsWith<IllegalStateException> {
            rejected.orThrow()
        }
    }

    @Test
    fun `applyRuleset still fail-closes by unpacking tryApplyRuleset`(
        @TempDir dir: Path,
    ) {
        System.setProperty("io.mazewall.fallback", "FAIL")
        Platform.setProvider(MockPlatformProvider())
        LinuxNative.setEngine(enosysCreateEngine())

        assertFailsWith<UnsupportedKernelFeatureException> {
            Landlock.applyRuleset(
                WorkerPolicyBuilder
                    .denyList(RuntimeProfile.NATIVE_IMAGE)
                    .allowFsRead(dir.toString())
                    .build()
                    .definition,
            )
        }
    }

    @Test
    fun `process-wide rejection identifies the required Landlock ABI capability`() {
        System.setProperty("io.mazewall.fallback", "FAIL")
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 5 })

        val result = LandlockSession(Policy.PURE_COMPUTE_UNSAFE.definition, processWide = true).tryApplyRuleset()
        val rejected = assertIs<LandlockApplyResult.Rejected>(result)

        assertContains(rejected.reason, "ABI v8")
        assertContains(rejected.reason, "LANDLOCK_RESTRICT_SELF_TSYNC")
        assertTrue(!rejected.reason.contains("Linux 7.0"))
    }

    @ParameterizedTest
    @CsvSource("false,0,true", "true,2,true", "true,2,false")
    fun `scope reaches the kernel and TSYNC rejection supplies no proof`(
        scopeSignals: Boolean,
        expectedMask: Long,
        acceptRestriction: Boolean,
    ) {
        Platform.setProvider(MockPlatformProvider().apply { mockLandlockAbiVersion = 8 })
        val calls = mutableListOf<String>()
        val engine = object : MockNativeEngine() {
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
                        assertEquals(expectedMask, LandlockRulesetAttrSegment(assertIs<NativeArg.MemoryArg>(a1).value.unwrap).getScoped())
                        assertEquals(NativeArg.LongArg(24), a2)
                        calls.add("create")
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42).testAcquisition()
                    }
                    NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> {
                        assertEquals(NativeArg.LongArg(8), a2)
                        calls.add("restrict")
                        if (acceptRestriction) {
                            LinuxNative.SyscallResult.Success(0L)
                        } else {
                            LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1)
                        }
                    }
                    else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
        }

        val result = LandlockSession(
            processWide = true,
            onRestrictionApplied = { calls.add("applied") },
            fallback = Platform.FallbackBehavior.FAIL,
            native = engine,
            ipcScope = if (scopeSignals) LandlockIpcScope.SIGNALS else LandlockIpcScope.NONE,
        ).tryApplyRuleset()

        if (acceptRestriction) {
            assertIs<LandlockApplyResult.Applied>(result)
            assertEquals(listOf("create", "restrict", "applied"), calls)
        } else {
            assertEquals(NativeConstants.EPERM, assertIs<LandlockApplyResult.Rejected>(result).errno)
            assertEquals(listOf("create", "restrict"), calls)
        }
    }

    @Test
    fun `create-ruleset failure retains the lifecycle phase`() {
        System.setProperty("io.mazewall.fallback", "FAIL")
        Platform.setProvider(MockPlatformProvider())
        LinuxNative.setEngine(enosysCreateEngine())

        val session = LandlockSession(Policy.PURE_COMPUTE_UNSAFE.definition)
        assertIs<LandlockApplyResult.Rejected>(session.tryApplyRuleset())

        val failed = assertIs<LandlockState.Failed>(session.state)
        assertIs<LandlockState.CreatingRuleset>(failed.previous)
    }

    @Test
    fun `add-rule failure retains the configuring lifecycle phase`(
        @TempDir dir: Path,
    ) {
        System.setProperty("io.mazewall.fallback", "FAIL")
        Platform.setProvider(MockPlatformProvider())
        LinuxNative.setEngine(object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                when (nr) {
                NativeConstants.LANDLOCK_CREATE_RULESET_NR -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42).testAcquisition()
                NativeConstants.LANDLOCK_ADD_RULE_NR -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1)
                else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        })

        val policy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .allowFsRead(dir.toString())
            .build()
            .definition
        val session = LandlockSession(policy)
        assertIs<LandlockApplyResult.Rejected>(session.tryApplyRuleset())

        val failed = assertIs<LandlockState.Failed>(session.state)
        assertIs<LandlockState.ConfiguringRuleset>(failed.previous)
    }

    @Test
    fun `restrict-self failure retains the enforcing lifecycle phase`() {
        System.setProperty("io.mazewall.fallback", "FAIL")
        Platform.setProvider(MockPlatformProvider())
        LinuxNative.setEngine(object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                when (nr) {
                NativeConstants.LANDLOCK_CREATE_RULESET_NR -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42).testAcquisition()
                NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1)
                else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
            }
        })

        val session = LandlockSession(Policy.PURE_COMPUTE_UNSAFE.definition)
        assertIs<LandlockApplyResult.Rejected>(session.tryApplyRuleset())

        val failed = assertIs<LandlockState.Failed>(session.state)
        assertIs<LandlockState.Enforcing>(failed.previous)
    }

    @Test
    fun `restrict-self EPERM stays the rejection when ruleset close returns EIO`() {
        System.setProperty("io.mazewall.fallback", "FAIL")
        Platform.setProvider(MockPlatformProvider())
        val engine = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: io.mazewall.platform.syscall.NativeArg,
                a2: io.mazewall.platform.syscall.NativeArg,
                a3: io.mazewall.platform.syscall.NativeArg,
                a4: io.mazewall.platform.syscall.NativeArg,
                a5: io.mazewall.platform.syscall.NativeArg,
                a6: io.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                when (nr) {
                    NativeConstants.LANDLOCK_CREATE_RULESET_NR ->
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(42).testAcquisition()
                    NativeConstants.LANDLOCK_RESTRICT_SELF_NR ->
                        LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1)
                    else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
        }
        engine.fileSystem.onClose = { fd ->
            if (fd.role == FileDescriptorRole.Ruleset) {
                LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1)
            } else {
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(0L)
            }
        }
        LinuxNative.setEngine(engine)

        val session = LandlockSession(Policy.PURE_COMPUTE_UNSAFE.definition)
        val rejected = assertIs<LandlockApplyResult.Rejected>(session.tryApplyRuleset())

        assertEquals(NativeConstants.EPERM, rejected.errno)
        assertContains(rejected.reason, "landlock_restrict_self")
        val thrown = assertFailsWith<IllegalStateException> { rejected.orThrow() }
        assertTrue(thrown !is NativeCloseFailure)
        assertTrue(
            thrown.suppressed.any {
                it is NativeCloseFailure && it.message.orEmpty().contains("errno=${NativeConstants.EIO}")
            },
        )
        val failed = assertIs<LandlockState.Failed>(session.state)
        assertIs<LandlockState.Enforcing>(failed.previous)
    }

    @Test
    fun `ContainedExecutors install receipt is not installed when landlock is rejected`(
        @TempDir dir: Path,
    ) {
        System.setProperty("io.mazewall.fallback", "WARN_AND_BYPASS")
        Platform.setProvider(MockPlatformProvider())
        LinuxNative.setEngine(enosysCreateEngine())

        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).allowFsRead(dir.toString()).build()
        val receipt = ContainedExecutors.installOnCurrentThread(policy)
        assertTrue(!receipt.installed)
        assertFailsWith<IllegalStateException> {
            receipt.requireInstalled()
        }
    }

    private fun enosysCreateEngine(): MockNativeEngine =
        object : MockNativeEngine() {
        override fun syscall(
            nr: Long,
            a1: io.mazewall.platform.syscall.NativeArg,
            a2: io.mazewall.platform.syscall.NativeArg,
            a3: io.mazewall.platform.syscall.NativeArg,
            a4: io.mazewall.platform.syscall.NativeArg,
            a5: io.mazewall.platform.syscall.NativeArg,
            a6: io.mazewall.platform.syscall.NativeArg,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
            if (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
                a1 is io.mazewall.platform.syscall.NativeArg.MemoryArg &&
                a1.value != ManagedSegment.NULL
            ) {
                return LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1)
            }
            if (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                return LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(5L).testAcquisition()
            }
            return super.syscall(nr, a1, a2, a3, a4, a5, a6)
        }
    }
}
