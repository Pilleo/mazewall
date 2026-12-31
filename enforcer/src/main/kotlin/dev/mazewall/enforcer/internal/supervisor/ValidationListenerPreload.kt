package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.ffi.enforcer.SupervisorResponseSegment
import dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.platform.daemon.DiagnosticLevel
import dev.mazewall.platform.daemon.DiagnosticSink
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.seccomp.SupervisedKind
import dev.mazewall.platform.socket.NonblockingUnixStream
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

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
            "dev.mazewall.enforcer.internal.supervisor.JVMValidationListener\$ValidationRequest",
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
            "dev.mazewall.enforcer.internal.supervisor.ScopingValidationState\$SafeToValidate\$Companion",
            DefaultStacktraceScopingPolicy::class.java.name,
            StacktraceScopingPolicy::class.java.name,
            SupervisorValidationChannel::class.java.name,
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$Companion",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$RequestRead",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$RequestRead\$Idle",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$RequestRead\$Receiving",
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
            SupervisorNotificationRouter::class.java.name,
            JvmVerdict::class.java.name,
            JvmVerdict.Deny::class.java.name,
            JvmVerdict.Allow::class.java.name,
            JvmVerdict.InjectFd::class.java.name,
            SupervisorRuntimeContext::class.java.name,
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
            "dev.mazewall.ffi.memory.TraceeMemoryReader\$InjectedReal",
            "dev.mazewall.ffi.memory.TraceeMemoryReader\$InjectedReal\$ProcessVmReadRetryBudget",
            "dev.mazewall.ffi.memory.TraceeMemoryReader\$InjectedReal\$ProcessVmReadRetryBudget\$Companion",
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
