package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.internal.supervisor.HelperPurpose
import io.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict
import io.mazewall.enforcer.internal.supervisor.LiveObservationProtocol
import io.mazewall.enforcer.internal.supervisor.LiveObservationRequest
import io.mazewall.enforcer.internal.supervisor.ParsedLiveOpen
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.MazewallException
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

/** Unlocked per-notification Live open/openat verifier producing ADDFD+SEND parameters or Deny. */
internal object LiveTaskAuthorizer {
    private const val MAX_LIVE_PATH_BYTES = 4096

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
                isTargetNarrowed(target.purpose, route, Tid(request.tid), checkNotNull(rawPath), first, bootstrap)
        val revalidated = if (narrowed) secondSnapshot(lease, first) else null
        return if (target != null && isRevalidatedMatch(lease, first, revalidated, expectedArgs, isCurrent)) {
            LiveAuthorizationVerdict.AuthorizeRead(
                target.purpose,
                target.index,
                target.suffix,
                route.openFlags,
                first.invocation.value,
                first.publication.value,
            )
        } else {
            LiveAuthorizationVerdict.Deny
        }
    }

    private fun isTargetNarrowed(
        purpose: HelperPurpose,
        route: ParsedLiveOpen,
        tid: Tid,
        rawPath: String,
        first: LiveSnapshot,
        bootstrap: OwnedStackScopingBootstrap,
    ): Boolean =
        purpose != HelperPurpose.Application ||
            bootstrap.narrowWithHandler(route.syscall, tid, rawPath, route.openFlags, first)

    private fun isRevalidatedMatch(
        lease: TaskLease,
        first: LiveSnapshot,
        revalidated: LiveSnapshot?,
        expectedArgs: LiveMatchArguments,
        isCurrent: () -> Boolean,
    ): Boolean =
        revalidated != null &&
            revalidated.invocation == first.invocation &&
            revalidated.publication == first.publication &&
            revalidated.invocation.value > 0L &&
            revalidated.publication.value > 0L &&
            matchLiveArguments(lease, revalidated, expectedArgs) == LiveArgumentMatch.Match &&
            isCurrent()

    internal fun parseLiveOpenRoute(
        arch: Int,
        nr: Int,
        args: LongArray,
        routes: Set<Syscall>,
    ): ParsedLiveOpen? = LiveObservationProtocol.parseLiveOpen(arch, nr, args)?.takeIf { it.syscall in routes }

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
        } catch (_: MazewallException) {
            null
        } catch (_: IllegalStateException) {
            null
        }
}
