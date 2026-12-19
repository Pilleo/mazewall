package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import io.mazewall.platform.daemon.DiagnosticLevel
import io.mazewall.platform.daemon.DiagnosticSink
import io.mazewall.platform.socket.NonblockingUnixStream

/**
 * Loads every type the JVM validation ACK path needs **before** seccomp is installed.
 *
 * Dummy I/O warmup is not a fix: if a class is still unloaded when USER_NOTIF
 * fires, the listener can block on the ClassLoader lock while the tracee waits
 * in the kernel. Fail closed if a listed type cannot be initialized.
 */
internal object ValidationListenerPreload {
    // SUPPRESSION-RATIONALE: Preloads the legacy catch superclass alongside the API exception before seccomp installation.
    @Suppress("DEPRECATION")
    internal val requiredBinaryNames: List<String> =
        listOf(
            JVMValidationListener::class.java.name,
            "io.mazewall.enforcer.internal.supervisor.JVMValidationListener\$ValidationInspection",
            JvmStackInspector::class.java.name,
            ScopingValidationState::class.java.name,
            ScopingValidationState.SafeToValidate::class.java.name,
            DefaultStacktraceScopingPolicy::class.java.name,
            StacktraceScopingPolicy::class.java.name,
            SupervisorValidationChannel::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Ready::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Retry::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.OwnerTerminated::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.Interrupted::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.TimedOut::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.PeerClosed::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.PollError::class.java.name,
            NonblockingUnixStream::class.java.name,
            NonblockingUnixStream.Companion::class.java.name,
            DiagnosticSink::class.java.name,
            DiagnosticLevel::class.java.name,
            ContainmentViolationException::class.java.name,
            io.mazewall.enforcer.ContainmentViolationException::class.java.name,
            SupervisorSessionHandler::class.java.name,
            SupervisorNotificationMachine::class.java.name,
            JvmVerdict.Deny::class.java.name,
            JvmVerdict.Allow::class.java.name,
            JvmVerdict.InjectFd::class.java.name,
            SupervisorRuntimeContext::class.java.name,
            ProcessIdentity::class.java.name,
            ProcessIdentityResolver::class.java.name,
            ProcProcessIdentityResolver::class.java.name,
            SpawnAuthorizationStore::class.java.name,
            "io.mazewall.enforcer.internal.supervisor.SpawnAuthorizationStore\$Entry",
            "io.mazewall.enforcer.internal.supervisor.SpawnAuthorizationStoreKt",
            SpawnRegistrationResult::class.java.name,
            SpawnRejection::class.java.name,
            SpawnAuthorizationResult::class.java.name,
            SpawnAuthorizationResult.Authorized::class.java.name,
            SpawnAuthorizationResult.Rejected::class.java.name,
            io.mazewall.platform.seccomp.SupervisedKind.Open::class.java.name,
            io.mazewall.platform.seccomp.SupervisedKind.Connect::class.java.name,
            io.mazewall.platform.seccomp.SupervisedKind.Accept::class.java.name,
            io.mazewall.platform.seccomp.SupervisedKind.Exec::class.java.name,
            io.mazewall.platform.seccomp.SupervisedKind.Spawn::class.java.name,
            io.mazewall.platform.seccomp.SupervisedKind.Unknown::class.java.name,
        )

    fun ensureLoaded() {
        val cl = ValidationListenerPreload::class.java.classLoader
        for (name in requiredBinaryNames) {
            Class.forName(name, true, cl)
        }
    }
}
