package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.SeccompInstallEvent
import dev.mazewall.ffi.enforcer.networking.SeccompInstallMachine
import dev.mazewall.ffi.enforcer.networking.SeccompInstallStage
import dev.mazewall.ffi.enforcer.networking.SeccompInstallState
import dev.mazewall.platform.lifecycle.Pid
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

internal class SupervisorAndInstallProductModelTest {
    private sealed interface InstallSync {
        data object InstallReadyStartsNotification : InstallSync

        data object InstallFailsMidNotification : InstallSync
    }

    @Test
    fun `product BFS proves SeccompInstall and SupervisorSession preserve monotonic failure and reply termination`() {
        val failure = IllegalStateException("install timeout")
        val report =
            StateMachineModelChecker.verifyProduct<SeccompInstallState, SupervisorSessionState, SeccompInstallEvent, SupervisorSessionEvent, InstallSync>(
                initialLeft = SeccompInstallState.Pending(SeccompInstallStage.Prepared) as SeccompInstallState,
                initialRight = SupervisorSessionState.AwaitingNotification as SupervisorSessionState,
                leftEvents = { install, _ -> installLeftEvents(install, failure) },
                rightEvents = { install, session ->
                    if (install.stage != SeccompInstallStage.Ready || isSessionTerminal(session)) {
                        emptyList()
                    } else {
                        sessionEvents(session)
                    }
                },
                syncEvents = { install, session -> installSyncEvents(install, session) },
                stepLeft = { install, _, event ->
                    val next = SeccompInstallMachine.evaluate(install, event).state
                    assertTrue(next.stage >= install.stage, "Install stage regressed: ${install.stage} -> ${next.stage}")
                    if (install is SeccompInstallState.Failed) {
                        assertTrue(next is SeccompInstallState.Failed, "Failed install state was not absorbing")
                    }
                    next
                },
                stepRight = { _, session, event ->
                    val transition = SupervisorSessionMachine.evaluate(session, event)
                    if (session == SupervisorSessionState.AwaitingJvmVerdict && event == SupervisorSessionEvent.Failed) {
                        assertEquals(SupervisorSessionEffect.Abort(NativeConstants.EPERM), transition.effect)
                    }
                    transition.state
                },
                stepSync = { install, session, sync -> stepInstallSync(install, session, sync, failure) },
                isTerminal = { install, session ->
                    install.stage == SeccompInstallStage.Ready && isSessionTerminal(session)
                },
                jointInvariant = { install, session ->
                    if (install is SeccompInstallState.Pending && install.stage != SeccompInstallStage.Ready) {
                        assertEquals(SupervisorSessionState.AwaitingNotification, session)
                    }
                },
                maxStates = 2_000,
            )
        assertTrue(report.visitedCount >= 12, "Expected rich install×supervisor state space, got ${report.visitedCount}")
        assertTrue(report.terminalCount >= 2)
    }

    private fun installLeftEvents(
        install: SeccompInstallState,
        failure: Throwable,
    ): List<SeccompInstallEvent> =
        buildList {
            when (install.stage) {
                SeccompInstallStage.Prepared -> add(SeccompInstallEvent.Advanced(SeccompInstallStage.Applied))
                SeccompInstallStage.Applied -> add(SeccompInstallEvent.Advanced(SeccompInstallStage.Transferred))
                SeccompInstallStage.Transferred -> add(SeccompInstallEvent.Advanced(SeccompInstallStage.Ready))
                SeccompInstallStage.Ready -> Unit
            }
            if (install is SeccompInstallState.Pending && install.stage != SeccompInstallStage.Ready) {
                add(SeccompInstallEvent.Failed(failure))
            }
        }

    private fun installSyncEvents(
        install: SeccompInstallState,
        session: SupervisorSessionState,
    ): List<InstallSync> =
        buildList {
            if (install is SeccompInstallState.Pending && install.stage == SeccompInstallStage.Ready && session == SupervisorSessionState.AwaitingNotification) {
                add(InstallSync.InstallReadyStartsNotification)
            }
            if (install is SeccompInstallState.Pending && !isSessionTerminal(session)) {
                add(InstallSync.InstallFailsMidNotification)
            }
        }

    private fun stepInstallSync(
        install: SeccompInstallState,
        session: SupervisorSessionState,
        sync: InstallSync,
        failure: Throwable,
    ): StateMachineModelChecker.ProductState<SeccompInstallState, SupervisorSessionState> =
        when (sync) {
            InstallSync.InstallReadyStartsNotification ->
                StateMachineModelChecker.ProductState(
                    install,
                    SupervisorSessionMachine.evaluate(session, SupervisorSessionEvent.NotificationReceived).state,
                )
            InstallSync.InstallFailsMidNotification -> {
                val nextInstall = SeccompInstallMachine.evaluate(install, SeccompInstallEvent.Failed(failure)).state
                val nextSession =
                    if (session == SupervisorSessionState.AwaitingNotification) {
                        SupervisorSessionState.Terminated
                    } else {
                        SupervisorSessionMachine.evaluate(session, SupervisorSessionEvent.Failed).state
                    }
                StateMachineModelChecker.ProductState(nextInstall, nextSession)
            }
        }

    @Test
    fun `product BFS proves ConfinedHelper and SupervisorSession never open before Ready and terminate cleanly`() {
        val digest = "0".repeat(64)
        val owner = dev.mazewall.enforcer.internal.execution
            .HelperBinding(Pid(10), 20L, 1L, digest, digest)
        val ancestry =
            HelperAncestry.parse(
                "uid=1,1,1,1\ngid=1,1,1,1\ngroups=\ncapInh=0000000000000000\ncapPrm=0000000000000000\n" +
                    "capEff=0000000000000000\ncapBnd=0000000000000000\ncapAmb=0000000000000000\n" +
                    "pidNs=(dev=1,ino=1)\nmountNs=(dev=1,ino=2)\nuserNs=(dev=1,ino=3)\n" +
                    "timeNs=(dev=1,ino=4)\ntimeChildNs=(dev=1,ino=4)\nmonotonicOffsetSec=0\nmonotonicOffsetNsec=0\n" +
                    "uidMap=$digest\ngidMap=$digest\nrootKey=(dev=1,ino=5)\nmountViewDigest=$digest\n" +
                    "noNewPrivs=0\nseccomp=0\nseccompFilters=0\nlineage=bootstrap-v1\n",
            )
        val appCap =
            HelperCapability(
                index = 0,
                purpose = HelperPurpose.Application,
                identity = HelperDescriptorIdentity(key = "(dev=1,ino=10)", mountId = 1, kind = HelperObjectKind.Directory),
                contentDigest = digest,
            )
        val runtimeCap =
            HelperCapability(
                index = 1,
                purpose = HelperPurpose.RuntimeSupport,
                identity = HelperDescriptorIdentity(key = "(dev=1,ino=11)", mountId = 1, kind = HelperObjectKind.Regular),
                contentDigest = digest,
            )
        val manifest = ConfinedManifest.create(owner, ancestry, listOf(appCap, runtimeCap))
        val binding = manifest.binding
        val deadline = ConfinedDeadline(10_000L)
        val readReq = ConfinedReadRequest(binding = binding, id = 1L, purpose = HelperPurpose.Application, index = 0, suffix = "a.txt")
        val cancelCause = IllegalStateException("stop")

        val report =
            StateMachineModelChecker.verifyProduct<ConfinedHelperState, SupervisorSessionState, ConfinedHelperEvent, SupervisorSessionEvent, Nothing>(
                initialLeft = ConfinedHelperState.Unsealed as ConfinedHelperState,
                initialRight = SupervisorSessionState.AwaitingNotification as SupervisorSessionState,
                leftEvents = { helper, _ -> confinedEvents(helper, manifest, binding, deadline, readReq, cancelCause) },
                rightEvents = { helper, session ->
                    if (isSessionTerminal(session)) {
                        emptyList()
                    } else if (helper is ConfinedHelperState.Ready) {
                        sessionEvents(session)
                    } else if (helper is ConfinedHelperState.Terminal) {
                        listOf(SupervisorSessionEvent.Failed)
                    } else {
                        emptyList()
                    }
                },
                stepLeft = { helper, _, event ->
                    val transition = ConfinedHelperMachine.evaluate(helper, event)
                    if (transition.effects.any { it is ConfinedHelperEffect.Open }) {
                        assertTrue(helper is ConfinedHelperState.Ready, "ConfinedHelperEffect.Open emitted before Ready: $helper")
                    }
                    if (helper is ConfinedHelperState.Terminal) {
                        assertEquals(emptyList(), transition.effects, "Terminal ConfinedHelperState emitted effects")
                    }
                    transition.state
                },
                stepRight = { _, session, event ->
                    SupervisorSessionMachine.evaluate(session, event).state
                },
                isTerminal = { helper, session ->
                    helper is ConfinedHelperState.Terminal && isSessionTerminal(session)
                },
                jointInvariant = { helper, session ->
                    if (helper is ConfinedHelperState.Unsealed || helper is ConfinedHelperState.Receiving || helper is ConfinedHelperState.Confining) {
                        assertEquals(SupervisorSessionState.AwaitingNotification, session)
                    }
                    if (helper is ConfinedHelperState.Ready && helper.active != null) {
                        assertEquals(ConfinedHelperState.Ready::class, helper::class)
                    }
                },
                maxStates = 5_000,
            )
        assertTrue(report.visitedCount >= 15, "Expected rich confined×supervisor state space, got ${report.visitedCount}")
        assertTrue(report.terminalCount >= 2)
    }

    private fun isSessionTerminal(state: SupervisorSessionState): Boolean = state == SupervisorSessionState.Replied || state == SupervisorSessionState.Terminated

    private fun sessionEvents(state: SupervisorSessionState): List<SupervisorSessionEvent> =
        when (state) {
            SupervisorSessionState.AwaitingNotification -> listOf(SupervisorSessionEvent.NotificationReceived)
            SupervisorSessionState.ResolvingPath ->
                listOf(
                    SupervisorSessionEvent.PathResolved(SupervisorRoute.Continue),
                    SupervisorSessionEvent.PathResolved(SupervisorRoute.AskJvm),
                    SupervisorSessionEvent.Failed,
                )
            SupervisorSessionState.SendingJvmRequest ->
                listOf(SupervisorSessionEvent.JvmRequestSent, SupervisorSessionEvent.JvmRequestFailed)
            SupervisorSessionState.AwaitingJvmVerdict ->
                listOf(
                    SupervisorSessionEvent.JvmVerdictReceived(SupervisorRoute.Continue),
                    SupervisorSessionEvent.JvmVerdictReceived(SupervisorRoute.Abort(NativeConstants.EPERM, "denied")),
                    SupervisorSessionEvent.Failed,
                )
            SupervisorSessionState.ExecutingReply ->
                listOf(SupervisorSessionEvent.ReplySucceeded, SupervisorSessionEvent.ReplyFailed)
            SupervisorSessionState.Replied,
            SupervisorSessionState.Terminated,
            -> emptyList()
        }

    private fun confinedEvents(
        state: ConfinedHelperState,
        manifest: ConfinedManifest,
        binding: ConfinedBinding,
        deadline: ConfinedDeadline,
        readReq: ConfinedReadRequest,
        cancelCause: Throwable,
    ): List<ConfinedHelperEvent> =
        when (state) {
            ConfinedHelperState.Unsealed ->
                listOf(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Setup(manifest, deadline)), ConfinedHelperEvent.Cancel(cancelCause))
            is ConfinedHelperState.Receiving -> receivingEvents(state, binding, deadline, cancelCause)
            is ConfinedHelperState.Confining ->
                listOf(ConfinedHelperEvent.Sealed(binding, deadline), ConfinedHelperEvent.Cancel(cancelCause))
            is ConfinedHelperState.Ready -> readyEvents(state, binding, deadline, readReq, cancelCause)
            is ConfinedHelperState.Stopping ->
                listOf(ConfinedHelperEvent.Stopped(binding, deadline), ConfinedHelperEvent.Cancel(cancelCause))
            is ConfinedHelperState.Terminal -> emptyList()
        }

    private fun receivingEvents(
        state: ConfinedHelperState.Receiving,
        binding: ConfinedBinding,
        deadline: ConfinedDeadline,
        cancelCause: Throwable,
    ): List<ConfinedHelperEvent> =
        when {
            state.setup == ConfinedSetupPhase.Validating ->
                listOf(ConfinedHelperEvent.SetupValidated(binding, deadline), ConfinedHelperEvent.Cancel(cancelCause))
            state.nextIndex < state.manifest.capabilities.size && state.phase == ConfinedTransfer.AwaitOffer ->
                listOf(
                    ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Offer, binding, state.nextIndex, deadline)),
                    ConfinedHelperEvent.Cancel(cancelCause),
                )
            state.phase == ConfinedTransfer.AwaitDescriptor ->
                listOf(ConfinedHelperEvent.RootAdopted(binding, state.nextIndex, deadline), ConfinedHelperEvent.Cancel(cancelCause))
            else ->
                listOf(
                    ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Root(ConfinedHelperProtocol.RootTag.Complete, binding, state.nextIndex, deadline)),
                    ConfinedHelperEvent.Cancel(cancelCause),
                )
        }

    private fun readyEvents(
        state: ConfinedHelperState.Ready,
        binding: ConfinedBinding,
        deadline: ConfinedDeadline,
        readReq: ConfinedReadRequest,
        cancelCause: Throwable,
    ): List<ConfinedHelperEvent> {
        val active = state.active
        if (active == null) {
            return buildList {
                if (state.lastRequest == 0L) {
                    add(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Read(readReq, deadline)))
                }
                add(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Stop(ConfinedHelperProtocol.StopTag.Stop, binding, StopReason.Normal, deadline)))
                add(ConfinedHelperEvent.Cancel(cancelCause))
            }
        }
        val phaseEvent =
            when (active.phase) {
                ConfinedTransfer.AwaitOffer ->
                    listOf(
                        ConfinedHelperEvent.Opened(binding, active.request.id, deadline),
                        ConfinedHelperEvent.Denied(binding, active.request.id, NativeConstants.EACCES, deadline),
                    )
                ConfinedTransfer.AwaitExpected ->
                    listOf(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Result(ConfinedHelperProtocol.ResultTag.Expected, binding, active.request.id, deadline)))
                ConfinedTransfer.AwaitDescriptor ->
                    listOf(ConfinedHelperEvent.ResultSent(binding, active.request.id, deadline))
                ConfinedTransfer.AwaitReceipt ->
                    listOf(ConfinedHelperEvent.ParentFrame(ConfinedHelperProtocol.Frame.Result(ConfinedHelperProtocol.ResultTag.Received, binding, active.request.id, deadline)))
                ConfinedTransfer.AwaitDone ->
                    listOf(ConfinedHelperEvent.ReadCompleted(binding, active.request.id, deadline))
            }
        return phaseEvent + ConfinedHelperEvent.Cancel(cancelCause)
    }
}
