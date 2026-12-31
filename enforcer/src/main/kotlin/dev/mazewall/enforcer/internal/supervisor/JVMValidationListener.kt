package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.daemon.DiagnosticLevel
import dev.mazewall.platform.daemon.DiagnosticSink
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SupervisedKind
import dev.mazewall.platform.seccomp.SupervisedSyscall
import dev.mazewall.platform.syscall.Arch
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger

internal class JVMValidationListener(
    private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val scopingPolicy: StacktraceScopingPolicy,
    private val runtime: SupervisorRuntimeContext = SupervisorRuntimeContext(),
    private val native: NativeEngine,
    private val onUnexpectedTermination: (Throwable) -> Unit = {},
    private val launch: (Thread) -> Unit = Thread::start,
    private val diagnostics: DiagnosticSink = DiagnosticSink.STDERR,
) {
    private val closed = AtomicBoolean(false)
    private val activeChannel = AtomicReference<SupervisorValidationChannel?>()
    private val logger = Logger.getLogger(JVMValidationListener::class.java.name)

    companion object {
        private const val SLOW_INSPECT_THRESHOLD_MS = 500L
        private const val SLOW_AUTH_THRESHOLD_MS = 500L
        private const val SLOW_TOTAL_THRESHOLD_MS = 1000L
        private const val DIAGNOSTIC_TAG = "JVM-VALIDATION"
    }

    fun start(readyLatch: CountDownLatch) {
        var ownedChannel: SupervisorValidationChannel? = null
        dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = {
                val channel = SupervisorValidationChannel(socketFd, native)
                ownedChannel = channel
                activeChannel.set(channel)
                if (closed.get()) channel.requestStop()

                launch(
                    Thread {
                        runValidationReactor(channel, readyLatch)
                    }.apply {
                        isDaemon = true
                        name = "supervisor-validation-listener-${socketFd.value}"
                    },
                )
            },
            rollback = {
                val channel = ownedChannel
                if (channel == null) native.fileSystem.close(socketFd).getOrThrow("close failed validation startup") else channel.retire()
            },
        )
    }

    fun requestStop() {
        closed.set(true)
        activeChannel.get()?.requestStop()
    }

    private fun runValidationReactor(
        channel: SupervisorValidationChannel,
        readyLatch: CountDownLatch,
    ) {
        diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "validation reactor thread started")
        var failure: Throwable? = null
        try {
            // SUPPRESSION-RATIONALE: [host-boundary] Non-owning wrapper over channel.inputStream; channel.close() owns the descriptor in finally.
            @Suppress("MissingUseCall")
            val dis = DataInputStream(BufferedInputStream(channel.inputStream))
            if (!acceptHandshake(dis, readyLatch)) return

            while (!closed.get()) {
                val request = channel.readRequest(dis, ::readValidationRequest) ?: break
                processValidationRequest(channel, request)
            }
        } catch (expectedStop: IOException) {
            if (!closed.get()) failure = expectedStop
        } catch (expectedStop: IllegalStateException) {
            if (!closed.get()) failure = expectedStop
        } catch (expectedStop: MazewallException) {
            if (!closed.get()) failure = expectedStop
        } finally {
            try {
                try {
                    runtime.retire()
                } finally {
                    channel.retire()
                }
            } finally {
                try {
                    if (!closed.get()) {
                        onUnexpectedTermination(failure ?: IllegalStateException("validation reactor exited unexpectedly"))
                    }
                } finally {
                    // An invalid ACK or startup failure releases the installer only after
                    // the installation lifetime has observed the listener's failed health.
                    readyLatch.countDown()
                }
            }
        }
    }

    private data class ValidationRequest(
        val id: Long,
        val pid: Int,
        val arch: Int,
        val parentPid: Int,
        val syscall: Int,
        val arguments: List<Any>,
    )

    private fun readValidationRequest(dis: DataInputStream): ValidationRequest? {
        val id = dis.readLong()
        val pid = dis.readInt()
        val arch = dis.readInt()
        val parentPid = dis.readInt()
        val syscall = dis.readInt()
        val arguments = when (val decoded = SupervisorValidationDecoder.arguments(dis, dis.readInt())) {
            is SupervisorValidationDecodeResult.Arguments -> decoded.values
            is SupervisorValidationDecodeResult.ProtocolViolation -> {
                logger.warning(decoded.reason)
                return null
            }
            SupervisorValidationDecodeResult.HandshakeAccepted -> error("argument decoder accepted a handshake")
        }
        return ValidationRequest(id, pid, arch, parentPid, syscall, arguments)
    }

    private fun processValidationRequest(
        channel: SupervisorValidationChannel,
        request: ValidationRequest,
    ) {
        diagnostics
            .emit(
                DiagnosticLevel.INFO,
                DIAGNOSTIC_TAG,
                "Received request: id=${request.id}, pid=${request.pid}, arch=${request.arch}, ppid=${request.parentPid}, nr=${request.syscall}, args=${request.arguments}",
            )
        val traceeArch = Arch.fromAudit(request.arch)
        val syscallResolution = SupervisorSyscallResolver.resolve(request.syscall, traceeArch)
        val startMs = System.currentTimeMillis()
        val targetThread = runtime.resolve(Tid(request.pid))
        val validationState = JvmStackInspector.inspect(request.syscall, request.arguments, targetThread)
        logSlowInspection(startMs, request)
        val isAllowed = authorizeValidation(validationState, syscallResolution, request.pid)
        logSlowValidation(startMs, request.syscall)
        sendValidationResponse(channel, request.id, request.syscall, traceeArch, syscallResolution, isAllowed)
    }

    private fun logSlowInspection(
        startMs: Long,
        request: ValidationRequest,
    ) {
        val elapsed = System.currentTimeMillis() - startMs
        if (elapsed > SLOW_INSPECT_THRESHOLD_MS) {
            logger.warning("[SUPERVISOR-DIAGNOSTIC] JvmStackInspector.inspect took ${elapsed}ms for syscall nr=${request.syscall}, args=${request.arguments}")
        }
    }

    private fun logSlowValidation(
        startMs: Long,
        syscall: Int,
    ) {
        val elapsed = System.currentTimeMillis() - startMs
        if (elapsed > SLOW_TOTAL_THRESHOLD_MS) {
            logger.warning("[SUPERVISOR-DIAGNOSTIC] JVM Validation total processing took ${elapsed}ms for syscall nr=$syscall")
        }
    }

    private fun acceptHandshake(
        dis: DataInputStream,
        readyLatch: CountDownLatch,
    ): Boolean {
        // Read handshake ACK
        diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "reading handshake ACK...")
        val ack = dis.readUnsignedByte()
        diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "handshake ACK received: $ack")
        when (val handshake = SupervisorValidationDecoder.handshake(ack)) {
            SupervisorValidationDecodeResult.HandshakeAccepted -> Unit
            is SupervisorValidationDecodeResult.ProtocolViolation -> {
                logger.warning(handshake.reason)
                return false
            }
            is SupervisorValidationDecodeResult.Arguments -> error("handshake decoder returned arguments")
        }
        readyLatch.countDown()
        return true
    }

    private fun authorizeValidation(
        validationState: ScopingValidationState,
        syscallResolution: SupervisorSyscallResolution,
        pidVal: Int,
    ): Boolean =
        when (validationState) {
            is ScopingValidationState.SafeToValidate -> {
                val stackTrace = validationState.rawStack.toList()
                when (syscallResolution) {
                    is SupervisorSyscallResolution.Known -> {
                        val authStartMs = System.currentTimeMillis()
                        val handler = scopingPolicy.handlers[syscallResolution.syscall]
                        val res = handler?.invoke(pidVal, validationState.argsList, stackTrace) ?: true
                        val authMs = System.currentTimeMillis() - authStartMs
                        if (authMs > SLOW_AUTH_THRESHOLD_MS) {
                            logger.warning("[SUPERVISOR-DIAGNOSTIC] scopingPolicy.authorize took ${authMs}ms for syscall ${syscallResolution.syscall}")
                        }
                        res
                    }
                    is SupervisorSyscallResolution.Unknown -> {
                        logger.warning(
                            "[SUPERVISOR-DIAGNOSTIC] Refusing unmapped syscall " +
                                "nr=${syscallResolution.number.nr} arch=${syscallResolution.arch}",
                        )
                        false
                    }
                }
            }
        }

    private fun sendValidationResponse(
        channel: SupervisorValidationChannel,
        id: Long,
        nr: Int,
        traceeArch: Arch,
        syscallResolution: SupervisorSyscallResolution,
        isAllowed: Boolean,
    ) {
        val kind = SupervisedSyscall.parse(traceeArch, SyscallNumber(nr)).kind
        val verdict =
            if (!isAllowed) {
                JvmVerdict.Deny(NativeConstants.EPERM)
            } else {
                when (syscallResolution) {
                    is SupervisorSyscallResolution.Unknown -> JvmVerdict.Deny(NativeConstants.EPERM)
                    is SupervisorSyscallResolution.Known ->
                        when (kind) {
                            is SupervisedKind.Accept -> JvmVerdict.InjectFd
                            is SupervisedKind.Open,
                            is SupervisedKind.Exec,
                            is SupervisedKind.Connect,
                            is SupervisedKind.Spawn,
                            is SupervisedKind.Unknown,
                            -> JvmVerdict.Allow
                        }
                }
            }

        channel.sendResponse(id, verdict, path = null)
    }
}
