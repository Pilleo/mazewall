package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.ffi.enforcer.memory.SupervisorProcessMemoryReader
import io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.SupervisorResponseSegment
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.daemon.DiagnosticLevel
import io.mazewall.platform.daemon.DiagnosticSink
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.SupervisedKind
import io.mazewall.platform.socket.NonblockingUnixStream
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall

/**
 * Loads every type the JVM validation ACK path needs **before** seccomp is installed.
 *
 * Dummy I/O warmup is not a fix: if a class is still unloaded when USER_NOTIF
 * fires, the listener can block on the ClassLoader lock while the tracee waits
 * in the kernel. Fail closed if a listed type cannot be initialized.
 */
internal object ValidationListenerPreload {
    internal val requiredBinaryNames: List<String> =
        listOf(
            JVMValidationListener::class.java.name,
            "io.mazewall.enforcer.internal.supervisor.JVMValidationListener\$ValidationInspection",
            "io.mazewall.enforcer.internal.supervisor.JVMValidationListener\$ValidationRequest",
            SupervisorValidationDecoder::class.java.name,
            SupervisorValidationDecodeResult::class.java.name,
            SupervisorValidationDecodeResult.HandshakeAccepted::class.java.name,
            SupervisorValidationDecodeResult.Arguments::class.java.name,
            SupervisorValidationDecodeResult.ProtocolViolation::class.java.name,
            SupervisorSyscallResolver::class.java.name,
            SupervisorSyscallResolution::class.java.name,
            SupervisorSyscallResolution.Known::class.java.name,
            SupervisorSyscallResolution.Unknown::class.java.name,
            JvmStackInspector::class.java.name,
            ScopingValidationState::class.java.name,
            ScopingValidationState.SafeToValidate::class.java.name,
            "io.mazewall.enforcer.internal.supervisor.ScopingValidationState\$SafeToValidate\$Companion",
            DefaultStacktraceScopingPolicy::class.java.name,
            StacktraceScopingPolicy::class.java.name,
            SupervisorValidationChannel::class.java.name,
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$Companion",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$RequestRead",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$RequestRead\$Idle",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$RequestRead\$Receiving",
            SupervisorValidationChannel.ValidationPollOutcome::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Ready::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Retry::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.OwnerTerminated::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.Interrupted::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.TimedOut::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.PeerClosed::class.java.name,
            SupervisorValidationChannel.ValidationPollOutcome.Failure.PollError::class.java.name,
            SupervisorResponseSegment::class.java.name,
            PollFdSegment::class.java.name,
            Deadline::class.java.name,
            NativeArena::class.java.name,
            NativeArena.Companion::class.java.name,
            NonblockingUnixStream::class.java.name,
            NonblockingUnixStream.Companion::class.java.name,
            DiagnosticSink::class.java.name,
            DiagnosticSink.Companion::class.java.name,
            DiagnosticLevel::class.java.name,
            ContainmentViolationException::class.java.name,
            requireNotNull(ContainmentViolationException::class.java.superclass).name,
            SupervisorSessionHandler::class.java.name,
            SupervisorNotificationMachine::class.java.name,
            JvmVerdict::class.java.name,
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
            SupervisedKind::class.java.name,
            SupervisedKind.Companion::class.java.name,
            SupervisedKind.Open::class.java.name,
            SupervisedKind.Connect::class.java.name,
            SupervisedKind.Accept::class.java.name,
            SupervisedKind.Exec::class.java.name,
            SupervisedKind.Spawn::class.java.name,
            SupervisedKind.Unknown::class.java.name,
            Arch::class.java.name,
            Arch.Companion::class.java.name,
            Syscall::class.java.name,
            SupervisorProcessMemoryReader::class.java.name,
            TraceeMemoryReader::class.java.name,
            TraceeMemoryReader.Companion::class.java.name,
            "io.mazewall.ffi.memory.TraceeMemoryReader\$InjectedReal",
            "io.mazewall.ffi.memory.TraceeMemoryReader\$InjectedReal\$ProcessVmReadRetryBudget",
            "io.mazewall.ffi.memory.TraceeMemoryReader\$InjectedReal\$ProcessVmReadRetryBudget\$Companion",
            TraceeMemoryReader.TruncatedStringException::class.java.name,
            TraceeMemoryReader.ReadRetryExhaustedException::class.java.name,
            TraceeMemoryReader.ReadInterruptedException::class.java.name,
            ResourceRetirement::class.java.name,
            ResourceRetirement.Companion::class.java.name,
        )

    fun ensureLoaded() {
        for (name in requiredBinaryNames) {
            Class.forName(name)
        }
    }
}
