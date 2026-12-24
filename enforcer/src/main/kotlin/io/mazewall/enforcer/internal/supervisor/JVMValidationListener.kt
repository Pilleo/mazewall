package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.ContainmentViolationException
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.MazewallException
import io.mazewall.platform.daemon.DiagnosticLevel
import io.mazewall.platform.daemon.DiagnosticSink
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.SyscallNumber
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SupervisedKind
import io.mazewall.platform.seccomp.SupervisedSyscall
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.File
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
        private const val MAX_EXEC_PATH_BYTES = 4096
        private const val DIAGNOSTIC_TAG = "JVM-VALIDATION"
    }

    fun start(readyLatch: CountDownLatch) {
        var ownedChannel: SupervisorValidationChannel? = null
        io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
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
        val inspection = inspectWithSpawnAuthorization(request.syscall, request.arguments, targetThread, request.parentPid, traceeArch)
        logSlowInspection(startMs, request)
        val isAllowed = inspection.spawnContextAccepted &&
            authorizeValidation(inspection.state, syscallResolution, request.pid, request.syscall, traceeArch)
        logSlowValidation(startMs, request.syscall)
        sendValidationResponse(channel, request.id, request.syscall, request.arguments, request.pid, traceeArch, syscallResolution, isAllowed)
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

    private data class ValidationInspection(
        val state: ScopingValidationState,
        val spawnContextAccepted: Boolean,
    )

    private fun inspectWithSpawnAuthorization(
        nr: Int,
        argsList: List<Any>,
        targetThread: Thread?,
        ppidVal: Int,
        traceeArch: Arch,
    ): ValidationInspection {
        var validationState = JvmStackInspector.inspect(nr, argsList, targetThread)
        var spawnContextAccepted = true

        // --- STACKTRACE PROPAGATION LOGIC ---
        if (nr == traceeArch[Syscall.EXECVE] || nr == traceeArch[Syscall.EXECVEAT]) {
            if (validationState is ScopingValidationState.SafeToValidate && validationState.rawStack.isEmpty()) {
                // Empty stack trace on execve suggests a child process.
                // Consume this session's authorization for the parent's exact process lifetime.
                when (val authorization = runtime.consumeSpawn(Pid(ppidVal))) {
                    is SpawnAuthorizationResult.Authorized -> {
                        validationState = ScopingValidationState.SafeToValidate.create(authorization.stack.toTypedArray(), nr, argsList)
                    }
                    is SpawnAuthorizationResult.Rejected -> {
                        logger.warning("Child exec authorization rejected for parent pid=$ppidVal: ${authorization.reason}")
                        spawnContextAccepted = false
                    }
                }
            }
        }
        return ValidationInspection(validationState, spawnContextAccepted)
    }

    private fun authorizeValidation(
        validationState: ScopingValidationState,
        syscallResolution: SupervisorSyscallResolution,
        pidVal: Int,
        nr: Int,
        traceeArch: Arch,
    ): Boolean =
        when (validationState) {
            is ScopingValidationState.SafeToValidate -> {
                val stackTrace = validationState.rawStack.toList()
                when (syscallResolution) {
                    is SupervisorSyscallResolution.Known -> {
                        val authStartMs = System.currentTimeMillis()
                        val handler = scopingPolicy.handlers[syscallResolution.syscall]
                        val res = handler?.invoke(Tid(pidVal), validationState.argsList, stackTrace) ?: true
                        val authMs = System.currentTimeMillis() - authStartMs
                        if (authMs > SLOW_AUTH_THRESHOLD_MS) {
                            logger.warning("[SUPERVISOR-DIAGNOSTIC] scopingPolicy.authorize took ${authMs}ms for syscall ${syscallResolution.syscall}")
                        }
                        if (res && (nr == traceeArch[Syscall.FORK] || nr == traceeArch[Syscall.VFORK] || nr == traceeArch[Syscall.CLONE])) {
                            val tgid = getTgid(pidVal)
                            stackTrace.isNotEmpty() &&
                                tgid != null &&
                                runtime.registerSpawn(Pid(tgid), stackTrace) == SpawnRegistrationResult.REGISTERED
                        } else {
                            res
                        }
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
        argsList: List<Any>,
        pidVal: Int,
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

        val execPath = if (isAllowed && kind is SupervisedKind.Exec) {
            resolveExecTargetPath(nr, argsList, pidVal, traceeArch)
        } else {
            null
        }
        if (execPath != null) {
            diagnostics.emit(DiagnosticLevel.INFO, DIAGNOSTIC_TAG, "sending exec path to daemon: $execPath")
        }
        channel.sendResponse(id, verdict, execPath)
    }

    private fun resolveExecTargetPath(
        nr: Int,
        argsList: List<Any>,
        pidVal: Int,
        traceeArch: Arch,
    ): String? {
        val fromDaemon = argsList.filterIsInstance<String>().firstOrNull()
        val raw = if (!fromDaemon.isNullOrEmpty()) {
            fromDaemon
        } else {
            readExecPathFromTracee(nr, argsList, pidVal, traceeArch)
        }
        return raw?.let(::canonicalizeExecPath)
    }

    private fun logExecPathFailure(
        pidVal: Int,
        failure: Exception,
    ): String? {
        logger.warning("JVM could not read exec path from pid=$pidVal: ${failure.message ?: failure.javaClass.simpleName}")
        return null
    }

    private fun execPathPointer(
        nr: Int,
        argsList: List<Any>,
        traceeArch: Arch,
    ): Long =
        when {
            nr == traceeArch[Syscall.EXECVE] && argsList.isNotEmpty() && argsList[0] is Long -> argsList[0] as Long
            nr == traceeArch[Syscall.EXECVEAT] && argsList.size > 1 && argsList[1] is Long -> argsList[1] as Long
            else -> 0L
        }

    private fun readExecPathFromTracee(
        nr: Int,
        argsList: List<Any>,
        pidVal: Int,
        traceeArch: Arch,
    ): String? {
        val pathPtr = execPathPointer(nr, argsList, traceeArch)
        return if (pathPtr == 0L) {
            null
        } else {
            try {
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        SupervisorProcessMemoryReader.readString(Tid(pidVal), pathPtr, MAX_EXEC_PATH_BYTES)
                    }
                }
            } catch (expectedTraceeReadFailure: ContainmentViolationException) {
                logExecPathFailure(pidVal, expectedTraceeReadFailure)
            } catch (expectedTraceeReadFailure: MazewallException) {
                logExecPathFailure(pidVal, expectedTraceeReadFailure)
            } catch (expectedTraceeReadFailure: IllegalArgumentException) {
                logExecPathFailure(pidVal, expectedTraceeReadFailure)
            } catch (expectedTraceeReadFailure: IllegalStateException) {
                logExecPathFailure(pidVal, expectedTraceeReadFailure)
            } catch (expectedTraceeReadFailure: java.io.IOException) {
                logExecPathFailure(pidVal, expectedTraceeReadFailure)
            }
        }
    }

    private fun canonicalizeExecPath(path: String): String? =
        when {
            path.startsWith("/proc/self/fd/") || path.startsWith("/proc/thread-self/fd/") -> null
            path.startsWith("/") -> path
            else -> resolveRelativeExecPath(path)
        }

    private fun resolveRelativeExecPath(path: String): String {
        val search = ArrayList<String>()
        System
            .getenv("PATH")
            ?.split(':')
            ?.filter { it.isNotEmpty() }
            ?.let { search.addAll(it) }
        search.add("/usr/bin")
        search.add("/bin")
        return search
            .map { dir -> File(dir, path) }
            .firstOrNull { candidate -> candidate.isFile }
            ?.absolutePath
            ?: path
    }

    private fun getTgid(tid: Int): Int? =
        try {
            File("/proc/$tid/status").useLines { lines ->
                lines
                    .firstOrNull { it.startsWith("Tgid:") }
                    ?.substringAfter("Tgid:")
                    ?.trim()
                    ?.toIntOrNull()
                    ?.takeIf { it > 0 }
            }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
}
