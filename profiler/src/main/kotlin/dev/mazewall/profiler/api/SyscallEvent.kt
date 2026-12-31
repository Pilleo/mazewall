package dev.mazewall.profiler.api

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.profiler.internal.decoder.legacyConnectResolution

/**
 * States for the syscall event resolution pipeline.
 */
internal sealed interface SyscallEventState {
    /** Raw registers captured from the kernel. */
    interface Raw : SyscallEventState

    /** Inspection finished; individual operand failures remain evidence, not proof of completeness. */
    interface Resolved : SyscallEventState
}

/**
 * A type-safe event representing a trapped system call in various stages of resolution.
 *
 * This class ensures that diagnostic events carry strongly-typed identifiers ([Tid])
 * and maintain immutability for the captured system call arguments and paths.
 * The original public primary constructor retains its named/default arguments. [fromResolution]
 * carries typed evidence through an immutable [paths] projection; passing that projection to
 * the same syscall preserves the evidence. An ordinary path list or a different syscall name
 * selects the conservative legacy adapter. All caller-supplied collections are snapshotted.
 *
 * ### ⚠️ FFM Memory Safety & Lifetime Invariant:
 * To prevent memory segment lifetime leaks, high GC pressure, and native memory leaks,
 * all data from foreign function and memory (FFM) `MemorySegment` objects (such as path strings
 * or raw register structs) **must be fully materialized into JVM heap objects** (e.g., standard
 * [String], [LongArray], [List], etc.) before crossing the [SyscallEvent] boundary into the compiler or logger.
 * No `MemorySegment` references, slices, or views of off-heap memory may escape or be stored within
 * any [SyscallEvent] instance.
 *
 * @param S The resolution state of the event (e.g., [SyscallEventState.Raw], [SyscallEventState.Resolved]).
 * @property tid The Thread ID (LWP) of the process that triggered the system call.
 * @property syscallName The mnemonic name of the system call (e.g., "OPENAT").
 * @param args The raw register arguments captured from the kernel.
 * @param paths The list of resolved filesystem paths extracted from the tracee's memory.
 * @param stackTrace The captured JVM stack trace of the triggering thread, if available.
 */
internal class SyscallEvent<out S : SyscallEventState>(
    val tid: Tid,
    val syscallName: String,
    args: List<Long>,
    paths: List<String> = emptyList(),
    stackTrace: List<String>? = null,
) {
    val args: List<Long> = java.util.List.copyOf(args)
    val pathResolution: PathResolution =
        if (paths is SyscallPaths && paths.syscallName == syscallName) paths.resolution else legacyPathResolution(syscallName, paths)
    internal val connectResolution: ConnectResolution =
        if (paths is SyscallPaths && paths.syscallName == syscallName && paths.connectArguments == this.args) paths.connect else legacyConnectResolution(syscallName)
    internal val execArgvResolution: ExecArgvResolution =
        if (paths is SyscallPaths && paths.syscallName == syscallName) paths.execArgv else legacyExecArgvResolution(syscallName)
    internal val openerExecutable: String? =
        if (paths is SyscallPaths && paths.syscallName == syscallName) paths.openerExecutable else null
    internal val openHowFlags: Long? =
        if (paths is SyscallPaths && paths.syscallName == syscallName) paths.openHowFlags else null
    val paths: List<String> = SyscallPaths(syscallName, pathResolution, connectResolution, this.args, execArgvResolution, openerExecutable, openHowFlags)
    val stackTrace: List<String>? = stackTrace?.let { java.util.List.copyOf(it) }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SyscallEvent<*>) return false
        if (tid != other.tid) return false
        if (syscallName != other.syscallName) return false
        if (args != other.args) return false
        if (pathResolution != other.pathResolution) return false
        if (connectResolution != other.connectResolution) return false
        if (execArgvResolution != other.execArgvResolution) return false
        if (openerExecutable != other.openerExecutable) return false
        if (openHowFlags != other.openHowFlags) return false
        if (stackTrace != other.stackTrace) return false
        return true
    }

    override fun hashCode(): Int {
        var result = tid.hashCode()
        result = 31 * result + syscallName.hashCode()
        result = 31 * result + args.hashCode()
        result = 31 * result + pathResolution.hashCode()
        result = 31 * result + connectResolution.hashCode()
        result = 31 * result + execArgvResolution.hashCode()
        result = 31 * result + (openerExecutable?.hashCode() ?: 0)
        result = 31 * result + (openHowFlags?.hashCode() ?: 0)
        result = 31 * result + (stackTrace?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String {
        return "SyscallEvent(tid=$tid, syscallName=$syscallName, args=$args, paths=$paths, stackTrace=${stackTrace ?: "none"}, pathResolution=$pathResolution)"
    }

    companion object {
        internal fun <S : SyscallEventState> fromEvidence(
            tid: Tid,
            syscallName: String,
            args: List<Long>,
            pathResolution: PathResolution,
            connectResolution: ConnectResolution,
            stackTrace: List<String>? = null,
            execArgvResolution: ExecArgvResolution = legacyExecArgvResolution(syscallName),
            openerExecutable: String? = null,
            openHowFlags: Long? = null,
        ): SyscallEvent<S> {
            val supportsSockaddr = syscallName.equals("CONNECT", ignoreCase = true) || syscallName.equals("BIND", ignoreCase = true)
            require(supportsSockaddr == (connectResolution != ConnectResolution.NotApplicable)) { "CONNECT/BIND evidence operation mismatch" }
            require(openHowFlags == null || syscallName.equals("OPENAT2", ignoreCase = true)) { "open_how.flags evidence is only valid for OPENAT2" }
            return SyscallEvent(
                tid,
                syscallName,
                args,
                SyscallPaths(
                    syscallName,
                    pathResolution,
                    connectResolution,
                    java.util.List.copyOf(args),
                    execArgvResolution,
                    openerExecutable,
                    openHowFlags,
                ),
                stackTrace,
            )
        }

        @JvmStatic
        @JvmOverloads
        fun <S : SyscallEventState> fromResolution(
            tid: Tid,
            syscallName: String,
            args: List<Long>,
            pathResolution: PathResolution,
            stackTrace: List<String>? = null,
        ): SyscallEvent<S> = SyscallEvent(tid, syscallName, args, SyscallPaths(syscallName, pathResolution), stackTrace)
    }
}

/** Ordinary immutable list semantics with heap-only evidence bound to its operation. */
private class SyscallPaths(
    val syscallName: String,
    val resolution: PathResolution,
    val connect: ConnectResolution = legacyConnectResolution(syscallName),
    val connectArguments: List<Long>? = null,
    val execArgv: ExecArgvResolution = legacyExecArgvResolution(syscallName),
    val openerExecutable: String? = null,
    val openHowFlags: Long? = null,
) : java.util.AbstractList<String>() {
    override val size: Int get() = resolution.paths.size

    override fun get(index: Int): String = resolution.paths[index]
}

/**
 * Extension function to safely transition a raw syscall event to a resolved state by attaching the resolved paths.
 */
internal fun SyscallEvent<SyscallEventState.Raw>.resolved(paths: List<String>): SyscallEvent<SyscallEventState.Resolved> = SyscallEvent(tid, syscallName, args, paths, stackTrace)

internal fun SyscallEvent<SyscallEventState.Raw>.resolved(resolution: PathResolution): SyscallEvent<SyscallEventState.Resolved> =
    SyscallEvent.fromResolution(tid, syscallName, args, resolution, stackTrace)
