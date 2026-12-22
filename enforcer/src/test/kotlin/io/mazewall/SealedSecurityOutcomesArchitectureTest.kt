package io.mazewall.enforcer.api

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import org.junit.jupiter.api.Assertions.assertEquals

@AnalyzeClasses(
    locations = [MazewallProductionLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, DoNotIncludeCompiledTestOutputs::class],
)
class SealedSecurityOutcomesArchitectureTest {
    @ArchTest
    fun sealedSecurityOutcomesHaveAClosedSubclassSet(allClasses: JavaClasses) {
        for ((parent, kids) in expectedSealedSubclasses()) {
            org.junit.jupiter.api.Assertions.assertTrue(
                allClasses.any { it.name == parent },
                "Missing expected sealed parent $parent in imported classes",
            )
            val actual = allClasses
                .filter { it.isAssignableTo(parent) && it.name != parent }
                .filter { !it.name.contains("DefaultImpls") }
                .filter { "\$\$" !in it.name }
                .map { it.name }
                .toSet()
            assertEquals(
                kids,
                actual,
                "Closed subclass set for $parent changed. Update evaluate()/when branches before adding a variant.",
            )
        }
    }

    private fun expectedSealedSubclasses(): Map<String, Set<String>> =
        executionAndPlatformSealedOutcomes() +
            confinedHelperSealedOutcomes() +
            supervisorSealedOutcomes() +
            policyAndDaemonSealedOutcomes()

    private fun executionAndPlatformSealedOutcomes(): Map<String, Set<String>> =
        mapOf(
            "io.mazewall.enforcer.internal.execution.LiveEndpointState" to setOf(
                "io.mazewall.enforcer.internal.execution.LiveEndpointState\$NotInstalled",
                "io.mazewall.enforcer.internal.execution.LiveEndpointState\$Installed",
                "io.mazewall.enforcer.internal.execution.LiveEndpointState\$Lost",
            ),
            "io.mazewall.ffi.internal.RealNativeStackContexts\$BootstrapResult" to setOf(
                "io.mazewall.ffi.internal.RealNativeStackContexts\$BootstrapResult\$Checked",
                "io.mazewall.ffi.internal.RealNativeStackContexts\$BootstrapResult\$Refused",
                "io.mazewall.ffi.internal.RealNativeStackContexts\$Companion\$CheckedImpl",
            ),
            "io.mazewall.ffi.internal.RealNativeStackContexts\$BootstrapResult\$Checked" to setOf(
                "io.mazewall.ffi.internal.RealNativeStackContexts\$Companion\$CheckedImpl",
            ),
            "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State" to setOf(
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State\$Constructing",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State\$Ready",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State\$Claiming",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State\$DomainOwned",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State\$TransferredSettled",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State\$Retiring",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$State\$PreparedSettled",
            ),
            "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event" to setOf(
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$Reserved",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$Enrolled",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$Sealed",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$Publish",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$ConstructionFailed",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$ClaimRequested",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$ResourcesClaimed",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$LandlockPrepared",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$PrepareWaitFailed",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$DomainCommit",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$ClaimFailed",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$DomainSettled",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$CloseRequested",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$DrainRequested",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$ReleaseRequested",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Event\$ReleaseCompleted",
            ),
            "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect" to setOf(
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect\$Notify",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect\$SubmitRelease",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect\$SubmitClaim",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect\$ObserveClaim",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect\$ObserveDomain",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect\$FailDomain",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$Effect\$Reject",
            ),
            "io.mazewall.enforcer.internal.execution.ScopingPreparation\$PrepareRequest" to setOf(
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$PrepareRequest\$Awaiting",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$PrepareRequest\$Failed",
            ),
            "io.mazewall.enforcer.internal.execution.ScopingPreparation\$ObservationOrigin" to setOf(
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$ObservationOrigin\$Claim",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$ObservationOrigin\$Domain",
            ),
            "io.mazewall.enforcer.internal.execution.ScopingPreparation\$WaitObservation" to setOf(
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$WaitObservation\$Initial",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation\$WaitObservation\$HistoryObservation",
            ),
            "io.mazewall.enforcer.internal.execution.FrozenStackScoping" to setOf(
                "io.mazewall.enforcer.internal.execution.FrozenStackScoping\$Legacy",
                "io.mazewall.enforcer.internal.execution.FrozenStackScoping\$Live",
            ),
            "io.mazewall.enforcer.internal.execution.CheckedOperations" to setOf(
                "io.mazewall.enforcer.internal.execution.CheckedOperationsImpl",
            ),
            "io.mazewall.platform.engine.InstallationState" to setOf(
                "io.mazewall.platform.engine.InstallationState\$Staging",
                "io.mazewall.platform.engine.InstallationState\$Sealed",
            ),
            "io.mazewall.platform.engine.LiveRead" to setOf(
                "io.mazewall.platform.engine.LiveRead\$Available",
                "io.mazewall.platform.engine.LiveRead\$Absent",
                "io.mazewall.platform.engine.LiveRead\$Incomplete",
                "io.mazewall.platform.engine.LiveRead\$Busy",
                "io.mazewall.platform.engine.LiveRead\$Stale",
                "io.mazewall.platform.engine.LiveRead\$Unsupported",
            ),
            "io.mazewall.platform.engine.LiveSetup" to setOf(
                "io.mazewall.platform.engine.LiveSetup\$Ready",
                "io.mazewall.platform.engine.LiveSetup\$Refused",
            ),
            "io.mazewall.platform.engine.LiveCompletion" to setOf(
                "io.mazewall.platform.engine.LiveCompletion\$Complete",
                "io.mazewall.platform.engine.LiveCompletion\$Pending",
                "io.mazewall.platform.engine.LiveCompletion\$Refused",
            ),
            "io.mazewall.enforcer.internal.execution.ExecutionTransition" to setOf(
                "io.mazewall.enforcer.internal.execution.ExecutionTransition\$Dispatch",
                "io.mazewall.enforcer.internal.execution.ExecutionTransition\$InlineCurrentWorker",
                "io.mazewall.enforcer.internal.execution.ExecutionTransition\$Reject",
            ),
            "io.mazewall.enforcer.api.execution.ExecutionEnd" to setOf(
                "io.mazewall.enforcer.api.execution.ExecutionEnd\$NotStarted",
                "io.mazewall.enforcer.api.execution.ExecutionEnd\$Finished",
            ),
            "io.mazewall.enforcer.api.execution.ExecutionGeneration" to setOf(
                "io.mazewall.enforcer.api.execution.ExecutionGeneration\$Unavailable",
                "io.mazewall.enforcer.api.execution.ExecutionGeneration\$InProcess",
                "io.mazewall.enforcer.api.execution.ExecutionGeneration\$PortalInputs",
            ),
            "io.mazewall.enforcer.api.execution.DrainReport" to setOf(
                "io.mazewall.enforcer.api.execution.DrainReport\$Complete",
                "io.mazewall.enforcer.api.execution.DrainReport\$Incomplete",
            ),
        )

    private fun confinedHelperSealedOutcomes(): Map<String, Set<String>> =
        mapOf(
            "io.mazewall.enforcer.internal.supervisor.SocketOperation" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SocketOperation\$Connect",
                "io.mazewall.enforcer.internal.supervisor.SocketOperation\$Accept",
                "io.mazewall.enforcer.internal.supervisor.SocketOperation\$OpenAt2",
            ),
            "io.mazewall.enforcer.internal.supervisor.SocketHelperResult" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SocketHelperResult\$Authority",
                "io.mazewall.enforcer.internal.supervisor.SocketHelperResult\$Connected",
                "io.mazewall.enforcer.internal.supervisor.SocketHelperResult\$Failed",
                "io.mazewall.enforcer.internal.supervisor.SocketHelperResult\$Accepted",
                "io.mazewall.enforcer.internal.supervisor.SocketHelperResult\$Opened",
            ),
            "io.mazewall.enforcer.internal.supervisor.SocketHelperRequest" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SocketHelperRequest\$Prewarm",
                "io.mazewall.enforcer.internal.supervisor.SocketHelperRequest\$Operation",
                "io.mazewall.enforcer.internal.supervisor.SocketHelperRequest\$Authority",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Setup",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Control",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Root",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Read",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Result",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Denied",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Rejected",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Stop",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol\$Frame\$Retired",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedHelperState" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperState\$Unsealed",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperState\$Receiving",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperState\$Confining",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperState\$Ready",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperState\$Stopping",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperState\$Terminal",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedSetupResult" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedSetupResult\$Ready",
                "io.mazewall.enforcer.internal.supervisor.ConfinedSetupResult\$Rejected",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation\$Ready",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation\$Rejected",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedSessionState" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedSessionState\$Unreserved",
                "io.mazewall.enforcer.internal.supervisor.ConfinedSessionState\$SettingUp",
                "io.mazewall.enforcer.internal.supervisor.ConfinedSessionState\$ConfinedReady",
                "io.mazewall.enforcer.internal.supervisor.ConfinedSessionState\$Retiring",
                "io.mazewall.enforcer.internal.supervisor.ConfinedSessionState\$Retired",
            ),
            "io.mazewall.enforcer.internal.supervisor.SocketHelperPool\$Work" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SocketHelperPool\$Work\$Legacy",
                "io.mazewall.enforcer.internal.supervisor.SocketHelperPool\$Work\$Confined",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedStage" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$SetupAccepted",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$RootAdopted",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$Quarantined",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$Forwarded",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$UpstreamAccepted",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$IntermediateCommitted",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$Done",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$Denied",
                "io.mazewall.enforcer.internal.supervisor.ConfinedStage\$Failed",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedRelayEvent" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedRelayEvent\$ParentFrame",
                "io.mazewall.enforcer.internal.supervisor.ConfinedRelayEvent\$StageCompleted",
                "io.mazewall.enforcer.internal.supervisor.ConfinedRelayEvent\$Tick",
                "io.mazewall.enforcer.internal.supervisor.ConfinedRelayEvent\$Cancel",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$BeginSetup",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$OfferRoot",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$FinishSetup",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$BeginRead",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$ResultForwarded",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$UpstreamReceived",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$IntermediateClosed",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperJob\$Command\$Cancel",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$ParentFrame",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$SetupValidated",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$RootAdopted",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$Sealed",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$Opened",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$Denied",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$ResultSent",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$ReadCompleted",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$Stopped",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEvent\$Cancel",
            ),
            "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$Send",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$Validate",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$ReceiveRoot",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$Seal",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$Open",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$SendResult",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$CommitResult",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$Stop",
                "io.mazewall.enforcer.internal.supervisor.ConfinedHelperEffect\$Abort",
            ),
        )

    private fun supervisorSealedOutcomes(): Map<String, Set<String>> =
        mapOf(
            "io.mazewall.platform.seccomp.BpfInstruction" to setOf(
                "io.mazewall.platform.seccomp.BpfInstruction\$Ld",
                "io.mazewall.platform.seccomp.BpfInstruction\$Alu",
                "io.mazewall.platform.seccomp.BpfInstruction\$Ret",
                "io.mazewall.platform.seccomp.BpfInstruction\$Jmp",
                "io.mazewall.platform.seccomp.BpfInstruction\$Ja",
            ),
            "io.mazewall.seccomp.BpfStatus" to setOf(
                "io.mazewall.seccomp.BpfStatus\$Unverified",
                "io.mazewall.seccomp.BpfStatus\$Verified",
            ),
            "io.mazewall.seccomp.ArgCheck" to setOf(
                "io.mazewall.seccomp.ArgCheck\$MaskEquals",
                "io.mazewall.seccomp.ArgCheck\$EqualsAny",
                "io.mazewall.seccomp.ArgCheck\$EqualsAny32",
            ),
            "io.mazewall.seccomp.BpfMacro" to setOf(
                "io.mazewall.seccomp.BpfMacro\$Instruction",
                "io.mazewall.seccomp.BpfMacro\$Conditional",
                "io.mazewall.seccomp.BpfMacro\$Jump",
                "io.mazewall.seccomp.BpfMacro\$Label",
            ),
            "io.mazewall.enforcer.api.CanonicalPolicyArtifact" to setOf(
                "io.mazewall.enforcer.api.CanonicalPolicyArtifact\$Worker",
                "io.mazewall.enforcer.api.CanonicalPolicyArtifact\$Process",
            ),
            "io.mazewall.enforcer.internal.supervisor.TraceeProcAuthority\$DirectoryKey" to setOf(
                "io.mazewall.enforcer.internal.supervisor.TraceeProcAuthority\$DirectoryKey\$Root",
                "io.mazewall.enforcer.internal.supervisor.TraceeProcAuthority\$DirectoryKey\$Cwd",
                "io.mazewall.enforcer.internal.supervisor.TraceeProcAuthority\$DirectoryKey\$Imported",
            ),
            "io.mazewall.platform.seccomp.daemon.PreludeOutcome" to setOf(
                "io.mazewall.platform.seccomp.daemon.PreludeOutcome\$LegacyListener",
                "io.mazewall.platform.seccomp.daemon.PreludeOutcome\$Handled",
                "io.mazewall.platform.seccomp.daemon.PreludeOutcome\$LiveListener",
            ),
            "io.mazewall.ffi.enforcer.networking.SeccompInstallState" to setOf(
                "io.mazewall.ffi.enforcer.networking.SeccompInstallState\$Pending",
                "io.mazewall.ffi.enforcer.networking.SeccompInstallState\$Failed",
            ),
            "io.mazewall.ffi.enforcer.networking.SeccompInstallEvent" to setOf(
                "io.mazewall.ffi.enforcer.networking.SeccompInstallEvent\$Advanced",
                "io.mazewall.ffi.enforcer.networking.SeccompInstallEvent\$Failed",
            ),
            "io.mazewall.ffi.enforcer.networking.SeccompListenerStartup" to setOf(
                "io.mazewall.ffi.enforcer.networking.SeccompListenerStartup\$Ready",
                "io.mazewall.ffi.enforcer.networking.SeccompListenerStartup\$Failed",
            ),
            "io.mazewall.platform.seccomp.daemon.NotificationProgress" to setOf(
                "io.mazewall.platform.seccomp.daemon.NotificationProgress\$Await",
                "io.mazewall.platform.seccomp.daemon.NotificationProgress\$Ready",
            ),
            "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$UnsupportedAuthority",
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$Continue",
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$Value",
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$Error",
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$AddFdAndReply",
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$AcceptedSocket",
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$SecureExecAndReply",
                "io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect\$Recycle",
            ),
            "io.mazewall.enforcer.internal.supervisor.ReplyExecutionResult" to setOf(
                "io.mazewall.enforcer.internal.supervisor.ReplyExecutionResult\$ReplySucceeded",
                "io.mazewall.enforcer.internal.supervisor.ReplyExecutionResult\$ReplyFailed",
            ),
            "io.mazewall.enforcer.internal.supervisor.JvmExchangeResult" to setOf(
                "io.mazewall.enforcer.internal.supervisor.JvmExchangeResult\$Verdict",
                "io.mazewall.enforcer.internal.supervisor.JvmExchangeResult\$Timeout",
                "io.mazewall.enforcer.internal.supervisor.JvmExchangeResult\$Malformed",
                "io.mazewall.enforcer.internal.supervisor.JvmExchangeResult\$TransportFailed",
            ),
            "io.mazewall.enforcer.internal.supervisor.SupervisorDescriptorResult" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SupervisorDescriptorResult\$Opened",
                "io.mazewall.enforcer.internal.supervisor.SupervisorDescriptorResult\$Denied",
            ),
            "io.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict" to setOf(
                "io.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict\$Deny",
                "io.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict\$AuthorizeRead",
            ),
            "io.mazewall.enforcer.internal.supervisor.FdInjectionResult" to setOf(
                "io.mazewall.enforcer.internal.supervisor.FdInjectionResult\$Injected",
                "io.mazewall.enforcer.internal.supervisor.FdInjectionResult\$Failed",
            ),
            "io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome" to setOf(
                "io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome\$Complete",
                "io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome\$Incomplete",
            ),
            "io.mazewall.enforcer.internal.supervisor.SpawnAuthorizationResult" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SpawnAuthorizationResult\$Authorized",
                "io.mazewall.enforcer.internal.supervisor.SpawnAuthorizationResult\$Rejected",
            ),
            "io.mazewall.enforcer.api.KernelCapability" to setOf(
                "io.mazewall.enforcer.api.KernelCapability\$Available",
                "io.mazewall.enforcer.api.KernelCapability\$Unsupported",
                "io.mazewall.enforcer.api.KernelCapability\$Rejected",
                "io.mazewall.enforcer.api.KernelCapability\$ProbeFailed",
            ),
        )

    private fun policyAndDaemonSealedOutcomes(): Map<String, Set<String>> =
        mapOf(
            "io.mazewall.landlock.LandlockApplyResult" to setOf(
                "io.mazewall.landlock.LandlockApplyResult\$Applied",
                "io.mazewall.landlock.LandlockApplyResult\$Bypassed",
                "io.mazewall.landlock.LandlockApplyResult\$Rejected",
            ),
            "io.mazewall.landlock.SubprocessLandlockRuleset" to setOf(
                "io.mazewall.landlock.SubprocessLandlockRuleset\$Skipped",
                "io.mazewall.landlock.SubprocessLandlockRuleset\$Prepared",
            ),
            "io.mazewall.enforcer.api.ProcessNetworkPolicy" to setOf(
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$DenyAll",
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$PreConnectedProxy",
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$PreConnectedProxy\$SocketPair",
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$PreConnectedProxy\$UnixSocket",
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$AllowTcpConnect",
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$Unrestricted",
            ),
            "io.mazewall.enforcer.api.ProcessNetworkPolicy\$PreConnectedProxy" to setOf(
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$PreConnectedProxy\$SocketPair",
                "io.mazewall.enforcer.api.ProcessNetworkPolicy\$PreConnectedProxy\$UnixSocket",
            ),
            "io.mazewall.enforcer.api.TcpPortPolicy" to setOf(
                "io.mazewall.enforcer.api.TcpPortPolicy\$Unrestricted",
                "io.mazewall.enforcer.api.TcpPortPolicy\$AllowPorts",
            ),
            "io.mazewall.ffi.networking.SeccompConnection" to setOf(
                "io.mazewall.ffi.networking.SeccompConnection\$Accepted",
                "io.mazewall.ffi.networking.SeccompConnection\$FdAttached",
                "io.mazewall.ffi.networking.SeccompConnection\$Active",
            ),
            "io.mazewall.ffi.networking.SeccompConnectionEvent" to setOf(
                "io.mazewall.ffi.networking.SeccompConnectionEvent\$ListenerReceived",
                "io.mazewall.ffi.networking.SeccompConnectionEvent\$RecvFailed",
                "io.mazewall.ffi.networking.SeccompConnectionEvent\$PollIdle",
                "io.mazewall.ffi.networking.SeccompConnectionEvent\$PollFailed",
                "io.mazewall.ffi.networking.SeccompConnectionEvent\$AckSucceeded",
                "io.mazewall.ffi.networking.SeccompConnectionEvent\$AckFailed",
                "io.mazewall.ffi.networking.SeccompConnectionEvent\$SessionFinished",
            ),
            "io.mazewall.platform.daemon.UnixListenDaemonState" to setOf(
                "io.mazewall.platform.daemon.UnixListenDaemonState\$Uninitialized",
                "io.mazewall.platform.daemon.UnixListenDaemonState\$Listening",
                "io.mazewall.platform.daemon.UnixListenDaemonState\$Active",
                "io.mazewall.platform.daemon.UnixListenDaemonState\$ShuttingDown",
                "io.mazewall.platform.daemon.UnixListenDaemonState\$Terminated",
            ),
            "io.mazewall.enforcer.internal.supervisor.BypassPaths\$PathResolution" to setOf(
                "io.mazewall.enforcer.internal.supervisor.BypassPaths\$PathResolution\$Resolved",
                "io.mazewall.enforcer.internal.supervisor.BypassPaths\$PathResolution\$Missing",
                "io.mazewall.enforcer.internal.supervisor.BypassPaths\$PathResolution\$Unsafe",
            ),
            "io.mazewall.platform.seccomp.SupervisedKind" to setOf(
                "io.mazewall.platform.seccomp.SupervisedKind\$Open",
                "io.mazewall.platform.seccomp.SupervisedKind\$Connect",
                "io.mazewall.platform.seccomp.SupervisedKind\$Accept",
                "io.mazewall.platform.seccomp.SupervisedKind\$Exec",
                "io.mazewall.platform.seccomp.SupervisedKind\$Spawn",
                "io.mazewall.platform.seccomp.SupervisedKind\$Unknown",
            ),
            "io.mazewall.enforcer.internal.supervisor.SupervisorRoute" to setOf(
                "io.mazewall.enforcer.internal.supervisor.TerminalSupervisorRoute",
                "io.mazewall.enforcer.internal.supervisor.SupervisorRoute\$Continue",
                "io.mazewall.enforcer.internal.supervisor.SupervisorRoute\$AskJvm",
                "io.mazewall.enforcer.internal.supervisor.SupervisorRoute\$InjectFd",
                "io.mazewall.enforcer.internal.supervisor.SupervisorRoute\$SecureExec",
                "io.mazewall.enforcer.internal.supervisor.SupervisorRoute\$Abort",
            ),
            "io.mazewall.enforcer.internal.supervisor.JvmVerdict" to setOf(
                "io.mazewall.enforcer.internal.supervisor.JvmVerdict\$Deny",
                "io.mazewall.enforcer.internal.supervisor.JvmVerdict\$Allow",
                "io.mazewall.enforcer.internal.supervisor.JvmVerdict\$InjectFd",
            ),
            "io.mazewall.enforcer.internal.supervisor.JvmVerdictParse" to setOf(
                "io.mazewall.enforcer.internal.supervisor.JvmVerdictParse\$Known",
                "io.mazewall.enforcer.internal.supervisor.JvmVerdictParse\$Unknown",
            ),
            "io.mazewall.enforcer.state.ContainmentRegistryEffect" to setOf(
                "io.mazewall.enforcer.state.ContainmentRegistryEffect\$LandlockApplied",
                "io.mazewall.enforcer.state.ContainmentRegistryEffect\$SeccompInstalled",
                "io.mazewall.enforcer.state.ContainmentRegistryEffect\$EngineStateUpdated",
                "io.mazewall.enforcer.state.ContainmentRegistryEffect\$InstallationFailed",
                "io.mazewall.enforcer.state.ContainmentRegistryEffect\$CetLocked",
            ),
            "io.mazewall.enforcer.internal.supervisor.SupervisedOpen" to setOf(
                "io.mazewall.enforcer.internal.supervisor.SupervisedOpen\$Open",
                "io.mazewall.enforcer.internal.supervisor.SupervisedOpen\$OpenAt",
                "io.mazewall.enforcer.internal.supervisor.SupervisedOpen\$OpenAt2",
            ),
        )
}
