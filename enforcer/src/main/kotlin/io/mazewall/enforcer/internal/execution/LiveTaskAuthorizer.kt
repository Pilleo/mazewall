package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.internal.supervisor.HelperPurpose
import io.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict
import io.mazewall.enforcer.internal.supervisor.LiveObservationProtocol
import io.mazewall.enforcer.internal.supervisor.LiveObservationRequest
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.engine.LiveArgumentMatch
import io.mazewall.platform.engine.LiveBinding
import io.mazewall.platform.engine.LiveMatchArguments
import io.mazewall.platform.engine.LiveSnapshot
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.engine.matchLiveArguments
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall

internal data class ParsedLiveOpen(
    val syscall: Syscall,
    val pathAddr: Long,
    val openFlags: Int,
)

/** Unlocked per-notification Live open/openat verifier producing ADDFD+SEND parameters or Deny. */
internal object LiveTaskAuthorizer {
    private const val MAX_LIVE_PATH_BYTES = 4096
    private const val ARG_COUNT = 6
    private const val ARG_2 = 2
    private const val ARG_3 = 3
    private const val HIGH_UINT_SHIFT = 32
    private const val AT_FDCWD_UINT_MASK = 0xffff_ffffL

    fun authorize(
        request: LiveObservationRequest,
        lease: TaskLease,
        bootstrap: OwnedStackScopingBootstrap,
        plan: PreparedHelperReadPlan,
        native: NativeEngine,
        firstSnapshot: (TaskLease) -> LiveSnapshot?,
        secondSnapshot: (TaskLease, LiveSnapshot) -> LiveSnapshot?,
        isCurrent: () -> Boolean,
    ): LiveAuthorizationVerdict {
        val route = parseLiveOpenRoute(request.arch, request.nr, request.args, bootstrap.routes)
        val first = if (route != null) firstSnapshot(lease) else null
        val expectedArgs = if (route != null && first != null) matchArgumentsFor(first.binding, route) else null
        if (route == null || first == null || expectedArgs == null || matchLiveArguments(lease, first, expectedArgs) != LiveArgumentMatch.Match) {
            return LiveAuthorizationVerdict.Deny
        }
        val rawPath = readTraceePath(native, Tid(request.tid), route.pathAddr)
        val target = rawPath?.let(plan::resolveLiveRead)
        val narrowed =
            target != null &&
                (
                    target.purpose != HelperPurpose.Application ||
                        bootstrap.narrowWithHandler(route.syscall, Tid(request.tid), checkNotNull(rawPath), route.openFlags, first)
                )
        val revalidated = if (narrowed) secondSnapshot(lease, first) else null
        val matched =
            revalidated != null &&
                matchLiveArguments(lease, revalidated, expectedArgs) == LiveArgumentMatch.Match &&
                isCurrent()
        return if (matched && target != null) {
            LiveAuthorizationVerdict.AuthorizeRead(target.purpose, target.index, target.suffix, route.openFlags)
        } else {
            LiveAuthorizationVerdict.Deny
        }
    }

    internal fun parseLiveOpenRoute(
        arch: Int,
        nr: Int,
        args: LongArray,
        routes: Set<Syscall>,
    ): ParsedLiveOpen? {
        if (arch != Arch.AUDIT_ARCH_X86_64 || args.size != ARG_COUNT) return null
        val atFdcwdUnsigned = NativeConstants.AT_FDCWD.toLong() and AT_FDCWD_UINT_MASK
        val syscall: Syscall
        val dirfdOk: Boolean
        val pathAddr: Long
        val rawFlags: Long
        val rawMode: Long
        when (nr) {
            Arch.AMD64.open -> {
                syscall = Syscall.OPEN
                dirfdOk = true
                pathAddr = args[0]
                rawFlags = args[1]
                rawMode = args[ARG_2]
            }
            Arch.AMD64.openat -> {
                syscall = Syscall.OPENAT
                dirfdOk = args[0] == NativeConstants.AT_FDCWD.toLong() || args[0] == atFdcwdUnsigned
                pathAddr = args[1]
                rawFlags = args[ARG_2]
                rawMode = args[ARG_3]
            }
            else -> return null
        }
        val valid = syscall in routes &&
            dirfdOk &&
            pathAddr != 0L &&
            rawMode == 0L &&
            (rawFlags ushr HIGH_UINT_SHIFT) == 0L &&
            (rawFlags.toInt() and LiveObservationProtocol.LIVE_ALLOWED_OPEN_FLAGS.inv()) == 0
        return if (valid) ParsedLiveOpen(syscall, pathAddr, rawFlags.toInt()) else null
    }

    internal fun matchArgumentsFor(
        binding: LiveBinding,
        route: ParsedLiveOpen,
    ): LiveMatchArguments? =
        when (binding) {
            LiveBinding.Open0 -> LiveMatchArguments.Open0(route.pathAddr, route.openFlags, 0)
            LiveBinding.Openat0 ->
                if (route.syscall == Syscall.OPENAT) {
                    LiveMatchArguments.Openat0(NativeConstants.AT_FDCWD, route.pathAddr, route.openFlags, 0)
                } else {
                    null
                }
        }

    internal fun readTraceePath(
        native: NativeEngine,
        tid: Tid,
        pathAddr: Long,
    ): String? =
        try {
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    TraceeMemoryReader.captured(native).readString(tid, pathAddr, MAX_LIVE_PATH_BYTES)
                }
            }
        } catch (_: TraceeMemoryReader.ReadInterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (_: IllegalStateException) {
            null
        }
}
