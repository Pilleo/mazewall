@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.InstallationAssessor
import dev.mazewall.enforcer.api.InstallationScope
import dev.mazewall.enforcer.api.InstallationStage
import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.KernelFeatureSnapshot
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyBuilder
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.engine.FilterInstallationPlanner
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class WxRuntimeGuardAndInspectorTest {
    private val linuxSnapshot =
        KernelFeatureSnapshot(
            matrix =
                KernelFeatureMatrix(
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    seccompUserNotifSupported = true,
                    landlockAbiVersion = 8,
                    cetSupported = true,
                ),
            landlockCapability = KernelCapability.Available(8),
        )

    @Test
    fun `defaults allow executable mappings for HotSpot safety`() {
        assertTrue(PolicyDefinition<PolicyScope.ProcessWideSafe>().allowMmapExec)
        assertTrue(PolicyBuilder.process().build().allowMmapExec)
        val noExec = ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .definition
        val noExecNative = ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .denyExecutableMappings()
            .build()
            .definition
        assertTrue(noExec.allowMmapExec)
        assertFalse(noExecNative.allowMmapExec)
    }

    @Test
    fun `PolicyBuilder copyBaseFrom preserves false allowMmapExec`() {
        val base = PolicyBuilder.process().setExecutableMappings(false).build()
        val derived = PolicyBuilder.process().base(base).build()
        assertFalse(derived.allowMmapExec)
    }

    @Test
    fun `FilterInstallationPlanner preserves allowMmapExec true in install fragment`() {
        val policy =
            PolicyBuilder
                .process()
                .setExecutableMappings(true)
                .block(Syscall.PTRACE)
                .build()
        val decision = FilterInstallationPlanner.plan(policy, ContainerState())
        val install = decision as FilterInstallationPlanner.PlanDecision.Install
        assertTrue(install.fragment.allowMmapExec)
    }

    @Test
    fun `WxRuntimeGuard rejects allowMmapExec false outside Substrate VM`() {
        assertFalse(WxRuntimeGuard.isSubstrateVm())
        assertThrows<UnsupportedOperationException> {
            WxRuntimeGuard.requireSupported(allowMmapExec = false, context = "test", isSubstrateVm = { false })
        }
        // Allowed when Substrate VM or when allowMmapExec = true.
        WxRuntimeGuard.requireSupported(allowMmapExec = false, context = "test", isSubstrateVm = { true })
        WxRuntimeGuard.requireSupported(allowMmapExec = true, context = "test", isSubstrateVm = { false })
    }

    @Test
    fun `InstallationAssessor blocks allowMmapExec false for both PROCESS and THREAD on HotSpot`() {
        val wxPolicy = PolicyBuilder.process().setExecutableMappings(false).build()
        for (processWide in listOf(true, false)) {
            val blocked =
                InstallationAssessor.assess(
                    policy = wxPolicy,
                    processWide = processWide,
                    isLinux = true,
                    seccompSupported = true,
                    snapshot = linuxSnapshot,
                    fallback = Platform.FallbackBehavior.FAIL,
                    virtualThread = false,
                    isSubstrateVm = { false },
                )
            assertFalse(blocked.installable)
            assertEquals(if (processWide) InstallationScope.PROCESS else InstallationScope.THREAD, blocked.scope)
            assertTrue(InstallationStage.SECCOMP in blocked.blockedStages)
            assertTrue(blocked.blockingReasons.any { it.contains("allowMmapExec=false") })

            val allowed =
                InstallationAssessor.assess(
                    policy = wxPolicy,
                    processWide = processWide,
                    isLinux = true,
                    seccompSupported = true,
                    snapshot = linuxSnapshot,
                    fallback = Platform.FallbackBehavior.FAIL,
                    virtualThread = false,
                    isSubstrateVm = { true },
                )
            assertTrue(allowed.installable)
        }
    }

    @Test
    fun `ProcessFilterInstaller rejects allowMmapExec false on HotSpot before side effects`() {
        val wxPolicy = ProcessFilterInstaller.denyProcessCreationDefinition(allowExecutableMappings = false)
        assertThrows<UnsupportedOperationException> {
            ProcessFilterInstaller.install(wxPolicy, native = null, cmdlineTokens = emptyList(), isSubstrateVm = { false })
        }
    }

    @Test
    fun `MmapExecInspector denies PERSONALITY and preserves stricter kill action`() {
        val arch = Arch.AMD64
        val inspector = MmapExecInspector()
        val killMmap = mapOf(arch[Syscall.MMAP] to SeccompAction.ACT_KILL_PROCESS)
        val context =
            InspectionContext(
                syscallActions = killMmap,
                defaultAction = SeccompAction.ACT_ALLOW,
                jvmCriticalNrs = emptySet(),
                allowMmapExec = false,
                allowNonThreadClone = true,
                allowUnsafePrctl = true,
            )
        val inspections = inspector.getInspections(arch, context)
        val mmap = inspections.single { it.syscallNumber == arch[Syscall.MMAP] }
        assertEquals(SeccompAction.ACT_KILL_PROCESS, mmap.ifNotMatched)

        val personality = inspections.single { it.syscallNumber == arch[Syscall.PERSONALITY] }
        val check = personality.check as ArgCheck.EqualsAny32
        assertEquals(emptyList<Int>(), check.allowedValues)
        assertEquals(SeccompAction.ACT_ERRNO(), personality.ifNotMatched)
    }

    @Test
    fun `SubprocessSeccompComposer enforces W^X and PERSONALITY only when requested`() {
        val arch = Arch.AMD64
        val defaultInsns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = 1000,
                    parentPgid = 1000,
                    networkPolicy = dev.mazewall.enforcer.api.ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = dev.mazewall.enforcer.api.ProcessDegradedPolicy.STRICT,
                ).instructions
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSimulator.simulate(defaultInsns, arch[Syscall.MMAP], arch.audit, longArrayOf(0L, 4096L, 0x7L, 0x22L, -1L, 0L)),
        )

        val wxInsns =
            SubprocessSeccompComposer
                .compile(
                    arch = arch,
                    parentTgid = 1000,
                    parentPgid = 1000,
                    networkPolicy = dev.mazewall.enforcer.api.ProcessNetworkPolicy.DenyAll,
                    degradedPolicy = dev.mazewall.enforcer.api.ProcessDegradedPolicy.STRICT,
                    enforceWx = true,
                    allowDynamicSharedLibs = false,
                ).instructions
        val eperm = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSimulator.simulate(wxInsns, arch[Syscall.MMAP], arch.audit, longArrayOf(0L, 4096L, 0x3L, 0x22L, -1L, 0L)),
        )
        assertEquals(
            eperm,
            BpfSimulator.simulate(wxInsns, arch[Syscall.MMAP], arch.audit, longArrayOf(0L, 4096L, 0x7L, 0x22L, -1L, 0L)),
        )
        assertEquals(
            eperm,
            BpfSimulator.simulate(wxInsns, arch[Syscall.MPROTECT], arch.audit, longArrayOf(0L, 4096L, 0x5L)),
        )
        assertEquals(
            eperm,
            BpfSimulator.simulate(wxInsns, arch[Syscall.PERSONALITY], arch.audit, longArrayOf(0x0400000L)),
        )
    }
}
