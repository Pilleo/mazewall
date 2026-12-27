package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.enforcer.api.RuntimeProfile
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertContains

class SupervisorInstallerWxGuardTest {
    @Test
    fun `installCapturedSupervisedFilterForThread rejects allowMmapExec false outside Substrate VM`() {
        val policy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).allowMmapExec(false).build()
        val capturedScoping = CapturedScopingPolicy.capture(DefaultStacktraceScopingPolicy)
        val failure =
            assertThrows<IllegalArgumentException> {
                SupervisorInstaller.installCapturedSupervisedFilterForThread(
                    policy = policy.definition,
                    capturedScoping = capturedScoping,
                    onFilterApplied = {},
                    native = MockNativeEngine(),
                    userNotifSupported = true,
                    isSubstrateVm = { false },
                )
            }
        assertContains(failure.message.orEmpty(), "allowMmapExec=false")
        assertContains(failure.message.orEmpty(), "Substrate VM")
    }

    @Test
    fun `installCapturedSupervisedFilterForThread passes W^X guard when isSubstrateVm is true`() {
        val policy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).allowMmapExec(false).build()
        val capturedScoping = CapturedScopingPolicy.capture(DefaultStacktraceScopingPolicy)
        try {
            // With isSubstrateVm = true, execution proceeds past the W^X guard (and fails later at mock install).
            val failure =
                assertThrows<Throwable> {
                    SupervisorInstaller.installCapturedSupervisedFilterForThread(
                        policy = policy.definition,
                        capturedScoping = capturedScoping,
                        onFilterApplied = {},
                        native = MockNativeEngine(),
                        userNotifSupported = true,
                        isSubstrateVm = { true },
                    )
                }
            assert(failure !is IllegalArgumentException || !failure.message.orEmpty().contains("allowMmapExec=false")) {
                "Expected W^X guard to allow Substrate VM, got: $failure"
            }
        } finally {
            SupervisorDaemonManager.getInstance().stop()
        }
    }
}
