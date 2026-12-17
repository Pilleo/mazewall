package io.mazewall.profiler.compiler

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.ExecArgvResolution
import io.mazewall.profiler.api.FsEffect
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.api.UringOp
import io.mazewall.profiler.internal.engine.SocketKind
import io.mazewall.profiler.internal.engine.SubprocessSocketInspector
import java.util.*

/**
 * BobCompiler parses semantic trace events produced by the Profiler session
 * and aggregates them into a [BillOfBehavior].
 */
internal object BobCompiler {
    private const val O_WRONLY = 1L
    private const val O_RDWR = 2L
    private const val O_CREAT = 64L
    private const val O_TRUNC = 512L
    private const val O_APPEND = 0x400L
    private const val O_TMPFILE = 0x410000L
    private const val CREAT_FLAG_MASK = O_WRONLY or O_CREAT or O_TRUNC

    /**
     * Parses the given semantic trace events and returns a [BillOfBehavior].
     */
    fun compile(events: List<TraceEvent>): BillOfBehavior = compileObservations(events.map { ProfileObservation.fromTraceEvent(it) })

    fun compileObservations(observations: List<ProfileObservation>): BillOfBehavior {
        val state = CompilerAccumulator()
        val socketKindsByTid = collectPerTidSocketKinds(observations)

        for (obs in observations) {
            when (obs) {
                is ProfileObservation.IoUring -> applyIoUring(obs, state)
                is ProfileObservation.Connect -> applyConnect(obs, socketKindsByTid, state)
                is ProfileObservation.Syscall -> applySyscall(obs, state)
            }
        }

        return BillOfBehavior.withEvidence(
            opens = state.opens,
            fsWritePaths = state.fsWritePaths,
            syscalls = state.syscalls,
            execs = state.execs,
            connects = state.connects,
            ioUringOps = state.ioUringOps,
            sbobEvidence =
                SbobObservationEvidence(
                    openDetails = state.openDetails,
                    execDetails = state.execDetails,
                    connectProtocols = state.connectProtocols,
                ),
        )
    }

    private fun applyIoUring(
        obs: ProfileObservation.IoUring,
        state: CompilerAccumulator,
    ) {
        state.ioUringOps.add(obs.opcode)
        when (val effect = FsEffect.ofUring(UringOp.parse(obs.opcode), obs.paths)) {
            is FsEffect.Write -> state.fsWritePaths.addAll(effect.paths)
            is FsEffect.Read, is FsEffect.UnknownOpenMode -> state.opens.addAll(effect.paths)
            is FsEffect.Unenforceable -> { }
        }
    }

    private fun applyConnect(
        obs: ProfileObservation.Connect,
        socketKindsByTid: Map<Tid, ObservedTransportProtocol?>,
        state: CompilerAccumulator,
    ) {
        state.connects.add(obs.endpoint)
        state.syscalls.add(Syscall.CONNECT)
        val protocol = obs.transportProtocol ?: prefixProtocol(obs.endpoint.host) ?: socketKindsByTid[obs.correlation.tid]
        if (protocol != null) {
            state.connectProtocols.getOrPut(obs.endpoint) { linkedSetOf() }.add(protocol)
        }
    }

    private fun prefixProtocol(host: String): ObservedTransportProtocol? =
        when {
            host.startsWith("udp:") -> ObservedTransportProtocol.UDP
            host.startsWith("sctp:") -> ObservedTransportProtocol.SCTP
            else -> null
        }

    private fun collectPerTidSocketKinds(observations: List<ProfileObservation>): Map<Tid, ObservedTransportProtocol?> {
        val observed = linkedMapOf<Tid, MutableSet<ObservedTransportProtocol?>>()
        for (obs in observations) {
            if (obs is ProfileObservation.Syscall && obs.name.equals("SOCKET", ignoreCase = true) && obs.args.size >= 2) {
                val kind =
                    SubprocessSocketInspector.classifySocket(
                        obs.args.getOrNull(0)?.toInt(),
                        obs.args.getOrNull(1)?.toInt(),
                        obs.args.getOrNull(2)?.toInt(),
                    )
                val proto =
                    when (kind) {
                        SocketKind.Tcp -> ObservedTransportProtocol.TCP
                        SocketKind.Udp -> ObservedTransportProtocol.UDP
                        SocketKind.Sctp -> ObservedTransportProtocol.SCTP
                        SocketKind.Raw, SocketKind.LocalOrNetlink, SocketKind.Unknown -> null
                    }
                observed.getOrPut(obs.correlation.tid) { linkedSetOf() }.add(proto)
            }
        }
        return observed.mapValues { (_, protos) -> protos.singleOrNull() }
    }

    private fun applySyscall(
        obs: ProfileObservation.Syscall,
        state: CompilerAccumulator,
    ) {
        val name = obs.name.uppercase(Locale.US)
        Syscall.tryParse(name)?.let { state.syscalls.add(it) }

        when (classify(name)) {
            SyscallEffect.Exec -> applyExec(obs, state)
            SyscallEffect.Open -> applyOpen(obs, state)
            SyscallEffect.FileSystemMutation -> applyMutation(obs, name, state)
            SyscallEffect.NoPathEffect -> Unit
            SyscallEffect.Read -> state.opens.addAll(obs.paths)
        }
    }

    private fun applyExec(
        obs: ProfileObservation.Syscall,
        state: CompilerAccumulator,
    ) {
        state.execs.addAll(obs.paths)
        val detail =
            when (val argv = obs.execArgvResolution) {
                is ExecArgvResolution.Resolved -> ObservedExecDetail(resolvedArgvs = setOf(argv.argv))
                is ExecArgvResolution.Failed -> ObservedExecDetail(hasUnresolvedArgv = true)
                ExecArgvResolution.NotApplicable -> ObservedExecDetail(hasUnresolvedArgv = true)
            }
        for (path in obs.paths) {
            state.execDetails[path] = state.execDetails[path]?.merge(detail) ?: detail
        }
    }

    private fun applyOpen(
        obs: ProfileObservation.Syscall,
        state: CompilerAccumulator,
    ) {
        val name = obs.name.uppercase(Locale.US)
        when (val evidence = obs.openFlagsEvidence) {
            is OpenFlagsEvidence.Complete -> applyCompleteOpen(obs.paths, evidence.value, obs.openerExecutable, state)
            is OpenFlagsEvidence.Incomplete ->
                throw IllegalArgumentException(
                    "$name requires complete open flags evidence; unresolved: ${evidence.unknownSymbols.joinToString(",")}",
                )
            null -> throw IllegalArgumentException("$name requires open flags evidence")
        }
    }

    private fun applyCompleteOpen(
        paths: List<String>,
        flags: Long,
        openerExecutable: String?,
        state: CompilerAccumulator,
    ) {
        if ((flags and NativeConstants.O_PATH.toLong()) != 0L) return
        if (isOpenWrite(flags)) {
            state.fsWritePaths.addAll(paths)
        } else {
            state.opens.addAll(paths)
        }
        val detail = ObservedOpenDetail(flagMasks = setOf(flags), processes = openerExecutable?.let(::setOf).orEmpty())
        for (path in paths) {
            state.openDetails[path] = state.openDetails[path]?.merge(detail) ?: detail
        }
    }

    private fun applyMutation(
        obs: ProfileObservation.Syscall,
        name: String,
        state: CompilerAccumulator,
    ) {
        state.fsWritePaths.addAll(obs.paths)
        if (name == "CREAT") {
            val detail =
                ObservedOpenDetail(
                    flagMasks = setOf(CREAT_FLAG_MASK),
                    processes = obs.openerExecutable?.let(::setOf).orEmpty(),
                )
            for (path in obs.paths) {
                state.openDetails[path] = state.openDetails[path]?.merge(detail) ?: detail
            }
        }
    }

    private class CompilerAccumulator {
        val opens = mutableSetOf<String>()
        val fsWritePaths = mutableSetOf<String>()
        val syscalls = mutableSetOf<Syscall>()
        val execs = mutableSetOf<String>()
        val connects = mutableSetOf<NetworkEndpoint>()
        val ioUringOps = mutableSetOf<String>()
        val openDetails = linkedMapOf<String, ObservedOpenDetail>()
        val execDetails = linkedMapOf<String, ObservedExecDetail>()
        val connectProtocols = linkedMapOf<NetworkEndpoint, MutableSet<ObservedTransportProtocol>>()
    }

    private fun classify(name: String): SyscallEffect =
        when (name) {
        "EXECVE", "EXECVEAT" -> SyscallEffect.Exec
        "OPEN", "OPENAT", "OPENAT2" -> SyscallEffect.Open
        "SOCKET", "CONNECT", "MMAP" -> SyscallEffect.NoPathEffect
        in FILE_SYSTEM_MUTATIONS -> SyscallEffect.FileSystemMutation
        else -> SyscallEffect.Read
    }

    private enum class SyscallEffect { Exec, Open, FileSystemMutation, NoPathEffect, Read }

    private val FILE_SYSTEM_MUTATIONS: Set<String> =
        setOf(
                "MKDIR",
                "MKDIRAT",
                "RMDIR",
                "UNLINK",
                "UNLINKAT",
                "RENAME",
                "RENAMEAT",
                "RENAMEAT2",
                "LINK",
                "LINKAT",
                "SYMLINK",
                "SYMLINKAT",
                "CHMOD",
                "FCHMODAT",
                "FCHMODAT2",
                "CHOWN",
                "LCHOWN",
                "FCHOWNAT",
                "CREAT",
                "TRUNCATE",
                "FTRUNCATE",
                "UTIME",
                "UTIMES",
                "UTIMENSAT",
                "MKNOD",
                "MKNODAT",
        )

    private fun isOpenWrite(flags: Long): Boolean {
        val accessMode = flags and 3L
        val isWriteMode = accessMode == O_WRONLY || accessMode == O_RDWR
        val hasCreateOrTrunc =
            (flags and O_CREAT) != 0L ||
                (flags and O_TRUNC) != 0L ||
                (flags and O_APPEND) != 0L ||
                (flags and O_TMPFILE) == O_TMPFILE
        return isWriteMode || hasCreateOrTrunc
    }
}
