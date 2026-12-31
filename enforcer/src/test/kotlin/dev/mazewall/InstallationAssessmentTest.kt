package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class InstallationAssessmentTest {
    @Test
    fun `unsupported platform is not installable even under WARN_AND_BYPASS`() {
        val bypassFallback = Platform.FallbackBehavior.entries
            .first { it.name.startsWith("WARN") }
        val provider =
            MockPlatformProvider().apply {
                mockOsName = "Linux"
                mockKernelSeccompSupport = false
            }

        val assessment =
            InstallationAssessor.assess(
                ProcessPolicyBuilder
                    .denyList()
                    .blockProcessCreation()
                    .build()
                    .definition,
                processWide = true,
                provider = provider,
                fallback = bypassFallback,
            )

        assertEquals(bypassFallback, assessment.fallback)
        assertFalse(assessment.installable, "fallback must not authorize a bypass")
        assertTrue(assessment.blockedStages.contains(InstallationStage.SECCOMP))
        assertFailsWith<InstallationRejectedException> { assessment.requireInstallable() }
    }

    data class BlockedAssessmentCase(
        val label: String,
        val processWide: Boolean,
        val configureProvider: MockPlatformProvider.() -> Unit,
        val policy: () -> PolicyDefinition<*>,
        val expectedStage: InstallationStage,
        val verifyAssessment: (InstallationAssessment) -> Unit = {},
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("blockedAssessmentCases")
    fun `blocked capabilities report expected failing stage`(case: BlockedAssessmentCase) {
        val provider =
            MockPlatformProvider().apply {
                mockOsName = "Linux"
                mockKernelSeccompSupport = true
                case.configureProvider(this)
            }
        val assessment =
            InstallationAssessor.assess(
                case.policy(),
                processWide = case.processWide,
                provider = provider,
                fallback = Platform.FallbackBehavior.FAIL,
            )
        assertFalse(assessment.installable)
        assertTrue(assessment.blockedStages.contains(case.expectedStage))
        case.verifyAssessment(assessment)
    }

    @Test
    fun `supported process-wide HOTSPOT baseline is installable and inspectable`() {
        val provider =
            MockPlatformProvider().apply {
                mockOsName = "Linux"
                mockKernelSeccompSupport = true
                mockSeccompTsyncSupported = true
            }
        val assessment =
            InstallationAssessor.assess(
                ProcessPolicyBuilder
                    .denyList()
                    .blockProcessCreation()
                    .build()
                    .definition,
                processWide = true,
                provider = provider,
                fallback = Platform.FallbackBehavior.FAIL,
            )
        assertTrue(assessment.installable)
        assertTrue(assessment.tsyncRequired)
        assertTrue(assessment.argumentRules.allowExecutableMappings)
        assertEquals(InstallationScope.PROCESS, assessment.scope)
        assessment.requireInstallable()
    }

    @Test
    fun `virtual thread execution blocks installation via pure overload`() {
        val provider =
            MockPlatformProvider().apply {
                mockOsName = "Linux"
                mockKernelSeccompSupport = true
                mockSeccompTsyncSupported = true
            }
        val assessment =
            InstallationAssessor.assess(
                ProcessPolicyBuilder
                    .denyList()
                    .blockProcessCreation()
                    .build()
                    .definition,
                processWide = false,
                provider = provider,
                fallback = Platform.FallbackBehavior.FAIL,
                virtualThread = true,
            )
        assertFalse(assessment.installable)
        assertTrue(assessment.virtualThread)
        assertEquals(listOf(InstallationStage.VIRTUAL_THREAD), assessment.blockedStages)
    }

    companion object {
        @JvmStatic
        fun blockedAssessmentCases(): Stream<BlockedAssessmentCase> =
            Stream.of(
            BlockedAssessmentCase(
                label = "landlock policy is blocked when ABI is missing",
                processWide = false,
                configureProvider = { mockLandlockAbiVersion = 0 },
                policy = {
                    WorkerPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .allowFsRead("/tmp")
                        .build()
                        .definition
                },
                expectedStage = InstallationStage.LANDLOCK,
                verifyAssessment = { assertTrue(it.landlockRequired) },
            ),
            BlockedAssessmentCase(
                label = "process-wide Landlock is blocked without TSYNC",
                processWide = true,
                configureProvider = { mockLandlockAbiVersion = 5 },
                policy = {
                    WorkerPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .allowFsRead("/tmp")
                        .build()
                        .definition
                },
                expectedStage = InstallationStage.LANDLOCK,
                verifyAssessment = { assertTrue(it.landlockRequired) },
            ),
            BlockedAssessmentCase(
                label = "notify policy is blocked without USER_NOTIF",
                processWide = false,
                configureProvider = { mockSeccompUserNotifSupported = false },
                policy = {
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .addAction(dev.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY, Syscall.OPENAT)
                        .build()
                        .definition
                },
                expectedStage = InstallationStage.USER_NOTIF,
                verifyAssessment = { assertTrue(it.userNotifRequired) },
            ),
            BlockedAssessmentCase(
                label = "process-wide USER_NOTIF is never installable",
                processWide = true,
                configureProvider = {
                    mockSeccompUserNotifSupported = true
                    mockSeccompTsyncSupported = true
                },
                policy = {
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .addAction(dev.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY, Syscall.OPENAT)
                        .build()
                        .definition
                },
                expectedStage = InstallationStage.USER_NOTIF,
                verifyAssessment = { assertTrue(it.userNotifRequired) },
            ),
            BlockedAssessmentCase(
                label = "non-Linux platform short-circuits probes and reports PLATFORM blocked stage cleanly",
                processWide = false,
                configureProvider = {
                    mockOsName = "Mac OS X"
                    mockKernelSeccompSupport = false
                    mockLandlockAbiVersion = 0
                },
                policy = {
                    ProcessPolicyBuilder
                    .denyList()
                    .blockProcessCreation()
                    .build()
                    .definition
                },
                expectedStage = InstallationStage.PLATFORM,
                verifyAssessment = { assertTrue(it.blockingReasons.contains("not Linux")) },
            ),
            BlockedAssessmentCase(
                label = "lockIntelCet policy is blocked when CET is not supported",
                processWide = false,
                configureProvider = { mockCetSupported = false },
                policy = {
                    ProcessPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .lockIntelCet()
                        .build()
                        .definition
                },
                expectedStage = InstallationStage.INTEL_CET,
                verifyAssessment = {
                    assertTrue(
                        it.blockingReasons.contains("lockIntelCet is true but Intel CET is not supported on this platform"),
                    )
                },
            ),
            BlockedAssessmentCase(
                label = "TCP port policy is blocked when Landlock ABI is below 4",
                processWide = false,
                configureProvider = { mockLandlockAbiVersion = 3 },
                policy = {
                    WorkerPolicyBuilder
                        .denyList()
                        .denyExecutableMappings()
                        .allowTcpConnectPorts(443)
                        .build()
                        .definition
                },
                expectedStage = InstallationStage.LANDLOCK,
                verifyAssessment = {
                    assertTrue(it.landlockRequired)
                    assertTrue(it.blockingReasons.any { reason -> reason.contains("ABI 4+") })
                },
            ),
        )
    }
}
