package dev.mazewall.enforcer.state

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.landlock.LandlockAbiProfile
import dev.mazewall.landlock.LandlockApplier
import dev.mazewall.landlock.LandlockApplyResult
import dev.mazewall.landlock.LandlockPlan
import dev.mazewall.seccomp.SeccompInstallationState
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

internal class InstallationMachineTest {
    @BeforeEach
    fun setUp() {
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    @AfterEach
    fun tearDown() {
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    @Test
    fun `happy path advances through all phases monotonically`() {
        val p0 = InstallationMachine.Phase.Uninitialized
        val p1 = assertIs<InstallationMachine.Transition.Allowed>(InstallationMachine.transition(p0, InstallationMachine.Event.BuildFilter)).next
        assertEquals(InstallationMachine.Phase.FilterBuilt, p1)

        val p2 = assertIs<InstallationMachine.Transition.Allowed>(InstallationMachine.transition(p1, InstallationMachine.Event.LockPrivileges)).next
        assertEquals(InstallationMachine.Phase.PrivilegesLocked, p2)

        val p3 = assertIs<InstallationMachine.Transition.Allowed>(InstallationMachine.transition(p2, InstallationMachine.Event.ApplyFilter)).next
        assertEquals(InstallationMachine.Phase.FilterApplied, p3)

        val p4 = assertIs<InstallationMachine.Transition.Allowed>(InstallationMachine.transition(p3, InstallationMachine.Event.Verify)).next
        assertEquals(InstallationMachine.Phase.Verified, p4)

        // Stacked filter install may start a fresh BuildFilter from Verified.
        val stacked = assertIs<InstallationMachine.Transition.Allowed>(InstallationMachine.transition(p4, InstallationMachine.Event.BuildFilter)).next
        assertEquals(InstallationMachine.Phase.FilterBuilt, stacked)
    }

    @Test
    fun `invalid and backward transitions fail closed as Rejected`() {
        assertIs<InstallationMachine.Transition.Rejected>(
            InstallationMachine.transition(InstallationMachine.Phase.Uninitialized, InstallationMachine.Event.LockPrivileges),
        )
        assertIs<InstallationMachine.Transition.Rejected>(
            InstallationMachine.transition(InstallationMachine.Phase.Uninitialized, InstallationMachine.Event.ApplyFilter),
        )
        assertIs<InstallationMachine.Transition.Rejected>(
            InstallationMachine.transition(InstallationMachine.Phase.Uninitialized, InstallationMachine.Event.Verify),
        )
        assertIs<InstallationMachine.Transition.Rejected>(
            InstallationMachine.transition(InstallationMachine.Phase.FilterBuilt, InstallationMachine.Event.BuildFilter),
        )
        assertIs<InstallationMachine.Transition.Rejected>(
            InstallationMachine.transition(InstallationMachine.Phase.FilterBuilt, InstallationMachine.Event.ApplyFilter),
        )
        assertIs<InstallationMachine.Transition.Rejected>(
            InstallationMachine.transition(InstallationMachine.Phase.PrivilegesLocked, InstallationMachine.Event.Verify),
        )
        assertIs<InstallationMachine.Transition.Rejected>(
            InstallationMachine.transition(InstallationMachine.Phase.Verified, InstallationMachine.Event.Fail("late")),
        )
    }

    @Test
    fun `failure step names map exhaustively from current phase`() {
        assertEquals("buildFilter", InstallationMachine.stepNameForFailure(InstallationMachine.Phase.Uninitialized))
        assertEquals("setNoNewPrivs", InstallationMachine.stepNameForFailure(InstallationMachine.Phase.FilterBuilt))
        assertEquals("installFilter", InstallationMachine.stepNameForFailure(InstallationMachine.Phase.PrivilegesLocked))
        assertEquals("verifyInstallation", InstallationMachine.stepNameForFailure(InstallationMachine.Phase.FilterApplied))
        assertEquals("verified", InstallationMachine.stepNameForFailure(InstallationMachine.Phase.Verified))
        assertEquals("customStep", InstallationMachine.stepNameForFailure(InstallationMachine.Phase.Failed("customStep")))
    }

    @Test
    fun `phaseOf maps every SeccompInstallationState`() {
        assertEquals(InstallationMachine.Phase.Uninitialized, InstallationMachine.phaseOf(SeccompInstallationState.Uninitialized))
        assertEquals(
            InstallationMachine.Phase.FilterBuilt,
            InstallationMachine.phaseOf(SeccompInstallationState.FilterBuilt(ManagedSegment.NULL)),
        )
        assertEquals(
            InstallationMachine.Phase.PrivilegesLocked,
            InstallationMachine.phaseOf(SeccompInstallationState.PrivilegesLocked(ManagedSegment.NULL)),
        )
        assertEquals(InstallationMachine.Phase.FilterApplied, InstallationMachine.phaseOf(SeccompInstallationState.SystemCallApplied))
        assertEquals(InstallationMachine.Phase.FilterApplied, InstallationMachine.phaseOf(SeccompInstallationState.FallbackPrctlApplied))
        assertEquals(InstallationMachine.Phase.Verified, InstallationMachine.phaseOf(SeccompInstallationState.Verified))
        assertEquals(
            InstallationMachine.Phase.Failed("installFilter"),
            InstallationMachine.phaseOf(SeccompInstallationState.Failed("installFilter", 1, RuntimeException("boom"))),
        )
    }

    @Test
    fun `ContainmentStateRegistry apply never regresses engineState`() {
        val failure = SeccompInstallationState.Failed("installFilter", 1, RuntimeException("boom"))
        ContainmentStateRegistry.apply(ContainmentRegistryEffect.EngineStateUpdated(processWide = false, state = failure))
        assertEquals(failure, ContainmentStateRegistry.threadState.engineState)

        ContainmentStateRegistry.apply(
            ContainmentRegistryEffect.EngineStateUpdated(processWide = false, state = SeccompInstallationState.Uninitialized),
        )
        assertEquals(failure, ContainmentStateRegistry.threadState.engineState)

        ContainmentStateRegistry.apply(
            ContainmentRegistryEffect.EngineStateUpdated(processWide = false, state = SeccompInstallationState.Verified),
        )
        assertEquals(SeccompInstallationState.Verified, ContainmentStateRegistry.threadState.engineState)

        ContainmentStateRegistry.apply(ContainmentRegistryEffect.EngineStateUpdated(processWide = false, state = failure))
        assertEquals(SeccompInstallationState.Verified, ContainmentStateRegistry.threadState.engineState)

        assertFalse(InstallationMachine.isMonotonic(SeccompInstallationState.Verified, failure))
        assertTrue(InstallationMachine.isMonotonic(failure, SeccompInstallationState.Verified))
    }

    @Test
    fun `LandlockApplier apply fails fast on missing ABI or TSYNC before opening any FD`() {
        var syscallCount = 0
        val engine = MockNativeEngine()
        engine.onSyscall = { _, _, _, _, _, _, _ ->
            syscallCount++
            error("Unexpected syscall before fail-fast check")
        }

        val unsupportedPlan =
            LandlockPlan(
                profile = LandlockAbiProfile(0),
                handledFs = 0L,
                processWide = false,
                description = "unsupported test",
            )
        val unsupported =
            LandlockApplier.apply(unsupportedPlan, engine, Platform.FallbackBehavior.FAIL) {
                error("populate must not run when Landlock is unsupported")
            }
        assertIs<LandlockApplyResult.Rejected>(unsupported)
        assertTrue(unsupported.unsupportedFeature)
        assertEquals(0, syscallCount)

        val noTsyncPlan =
            LandlockPlan(
                profile = LandlockAbiProfile(LandlockAbiProfile.ABI_AUDIT_LOG),
                handledFs = LandlockAbiProfile(LandlockAbiProfile.ABI_AUDIT_LOG).fullFsAccessMask(),
                processWide = true,
                description = "missing tsync test",
            )
        val noTsync =
            LandlockApplier.apply(noTsyncPlan, engine, Platform.FallbackBehavior.FAIL) {
                error("populate must not run when TSYNC is unavailable")
            }
        assertIs<LandlockApplyResult.Rejected>(noTsync)
        assertTrue(noTsync.unsupportedFeature)
        assertEquals(0, syscallCount)
    }
}
