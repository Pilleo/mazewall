package dev.mazewall.enforcer.api

import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class InstallationAssessmentMatrixTest {
    enum class PolicyKind(
        val buildDefinition: () -> PolicyDefinition<*>,
    ) {
        HOTSPOT({
            ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .definition
        }),
        LANDLOCK({
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead("/tmp")
                .build()
                .definition
        }),
        USER_NOTIF({
            ProcessPolicyBuilder
                .denyList()
                .addAction(SeccompAction.ACT_NOTIFY, Syscall.OPENAT)
                .build()
                .definition
        }),
        INTEL_CET({
            ProcessPolicyBuilder
                .denyList()
                .lockIntelCet()
                .build()
                .definition
        }),
    }

    data class MatrixCase(
        val osName: String,
        val seccompSupported: Boolean,
        val landlockAbi: Int,
        val userNotifSupported: Boolean,
        val tsyncSupported: Boolean,
        val cetSupported: Boolean,
        val processWide: Boolean,
        val policyKind: PolicyKind,
    ) {
        override fun toString(): String =
            "os=$osName, seccomp=$seccompSupported, llAbi=$landlockAbi, notify=$userNotifSupported, " +
                "tsync=$tsyncSupported, cet=$cetSupported, wide=$processWide, policy=$policyKind"
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("assessmentMatrix")
    fun `combinatorial capability matrix determines installability and blocked stages fail-closed`(case: MatrixCase) {
        val provider =
            MockPlatformProvider().apply {
                mockOsName = case.osName
                mockKernelSeccompSupport = case.seccompSupported
                mockLandlockAbiVersion = case.landlockAbi
                mockSeccompUserNotifSupported = case.userNotifSupported
                mockSeccompTsyncSupported = case.tsyncSupported
                mockCetSupported = case.cetSupported
            }
        val definition = case.policyKind.buildDefinition()
        val expectedBlockedStages = expectedBlockedStages(case)

        for (fallback in Platform.FallbackBehavior.entries) {
            val assessment =
                InstallationAssessor.assess(
                    definition,
                    processWide = case.processWide,
                    provider = provider,
                    fallback = fallback,
                )

            assertEquals(fallback, assessment.fallback)
            assertEquals(expectedBlockedStages, assessment.blockedStages)
            assertEquals(expectedBlockedStages.isEmpty(), assessment.installable)

            if (expectedBlockedStages.isEmpty()) {
                assessment.requireInstallable()
            } else {
                assertFalse(assessment.installable, "fallback=$fallback must never authorize blocked install")
                val rejected = assertFailsWith<InstallationRejectedException> { assessment.requireInstallable() }
                assertEquals(expectedBlockedStages, rejected.stages)
            }
            if (fallback != Platform.FallbackBehavior.FAIL) {
                assertTrue(assessment.warnings.any { it.contains("does not make an unsupported platform installable") })
            }
        }
    }

    private fun expectedBlockedStages(case: MatrixCase): List<InstallationStage> {
        val isLinux = case.osName == "Linux"
        val effectiveTsync = isLinux && case.tsyncSupported
        val effectiveUserNotif = isLinux && case.userNotifSupported
        val effectiveLandlockAbi = if (isLinux) case.landlockAbi else 0
        val effectiveCet = isLinux && case.cetSupported
        val landlockRequired = case.policyKind == PolicyKind.LANDLOCK
        val userNotifRequired = case.policyKind == PolicyKind.USER_NOTIF
        val cetRequired = case.policyKind == PolicyKind.INTEL_CET

        return buildList {
            if (!isLinux) add(InstallationStage.PLATFORM)
            if (!isLinux || !case.seccompSupported) add(InstallationStage.SECCOMP)
            if (case.processWide && !effectiveTsync) add(InstallationStage.TSYNC)
            if (userNotifRequired && (!effectiveUserNotif || case.processWide)) add(InstallationStage.USER_NOTIF)
            if (landlockRequired && (effectiveLandlockAbi <= 0 || (case.processWide && effectiveLandlockAbi < 8))) {
                add(InstallationStage.LANDLOCK)
            }
            if (cetRequired && !effectiveCet) add(InstallationStage.INTEL_CET)
        }
    }

    companion object {
        @JvmStatic
        fun assessmentMatrix(): Stream<MatrixCase> {
            val nonLinuxCases =
                listOf(false, true).flatMap { wide ->
                    PolicyKind.entries.map { policy ->
                        MatrixCase(
                            osName = "Mac OS X",
                            seccompSupported = false,
                            landlockAbi = 0,
                            userNotifSupported = false,
                            tsyncSupported = false,
                            cetSupported = false,
                            processWide = wide,
                            policyKind = policy,
                        )
                    }
                }
            val linuxCases =
                (0 until 32).flatMap { bits ->
                    listOf(0, 5, 8).flatMap { llAbi ->
                        PolicyKind.entries.map { policy ->
                            MatrixCase(
                                osName = "Linux",
                                seccompSupported = (bits and 1) != 0,
                                landlockAbi = llAbi,
                                userNotifSupported = (bits and 2) != 0,
                                tsyncSupported = (bits and 4) != 0,
                                cetSupported = (bits and 8) != 0,
                                processWide = (bits and 16) != 0,
                                policyKind = policy,
                            )
                        }
                    }
                }
            return (nonLinuxCases + linuxCases).stream()
        }
    }
}
