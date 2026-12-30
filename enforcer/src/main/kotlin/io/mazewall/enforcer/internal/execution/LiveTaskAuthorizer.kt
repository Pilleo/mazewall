@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.execution.LiveCorridorAccess
import io.mazewall.enforcer.internal.supervisor.HelperPurpose
import io.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict
import io.mazewall.enforcer.internal.supervisor.LiveObservationProtocol
import io.mazewall.enforcer.internal.supervisor.LiveObservationRequest
import io.mazewall.enforcer.internal.supervisor.ParsedLiveOpen
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.LiveWriteOpenPolicy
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
import io.mazewall.platform.syscall.Syscall
import java.security.MessageDigest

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
        if (route == null || first == null) return LiveAuthorizationVerdict.Deny
        val rawPath = readTraceePath(native, Tid(request.tid), route.pathAddr) ?: return LiveAuthorizationVerdict.Deny
        val expectedArgs = matchArgumentsFor(first.binding, route, rawPath)
        if (expectedArgs == null || matchLiveArguments(lease, first, expectedArgs) != LiveArgumentMatch.Match) {
            return LiveAuthorizationVerdict.Deny
        }
        val accesses = bootstrap.corridorAccessesFor(first)
        val target = resolveAuthorizedTarget(route, rawPath, accesses, plan) ?: return LiveAuthorizationVerdict.Deny
        val narrowed = isTargetNarrowed(target.purpose, route, Tid(request.tid), rawPath, first, bootstrap)
        val revalidated = if (narrowed) secondSnapshot(lease, first) else null
        if (!isRevalidatedMatch(lease, first, revalidated, expectedArgs, isCurrent)) {
            return LiveAuthorizationVerdict.Deny
        }
        if (isPathDigestBinding(first.binding)) {
            val rawPath2 = readTraceePath(native, Tid(request.tid), route.pathAddr)
            if (rawPath2 != rawPath) return LiveAuthorizationVerdict.Deny
        }
        val authorizedMode = if (target.purpose == HelperPurpose.ApplicationWrite) route.openMode and LiveWriteOpenPolicy.MAX_CREATE_MODE else 0
        return LiveAuthorizationVerdict.AuthorizeRead(
            target.purpose,
            target.index,
            target.suffix,
            route.openFlags,
            first.invocation.value,
            first.publication.value,
            openMode = authorizedMode,
        )
    }

    private fun resolveAuthorizedTarget(
        route: ParsedLiveOpen,
        rawPath: String,
        accesses: Set<LiveCorridorAccess>,
        plan: PreparedHelperReadPlan,
    ): LiveReadTarget? =
        when {
            LiveWriteOpenPolicy.isAllowedReadOpenFlags(route.openFlags) && LiveCorridorAccess.READ in accesses ->
                plan.resolveLiveRead(rawPath)
            LiveWriteOpenPolicy.isAllowedWriteOpenFlags(route.openFlags) &&
                LiveCorridorAccess.WRITE in accesses &&
                plan.writeRootPath != null ->
                plan.resolveLiveWrite(rawPath)
            else -> null
        }

    private fun isPathDigestBinding(binding: LiveBinding): Boolean =
        when (binding) {
            LiveBinding.FisOpen0, LiveBinding.FosOpen0, LiveBinding.RafOpen0 -> true
            LiveBinding.Open0, LiveBinding.Openat0 -> false
        }

    private fun isTargetNarrowed(
        purpose: HelperPurpose,
        route: ParsedLiveOpen,
        tid: Tid,
        rawPath: String,
        first: LiveSnapshot,
        bootstrap: OwnedStackScopingBootstrap,
    ): Boolean =
        when (purpose) {
            HelperPurpose.RuntimeSupport -> true
            HelperPurpose.Application, HelperPurpose.ApplicationWrite ->
                bootstrap.narrowWithHandler(route.syscall, tid, rawPath, route.openFlags, first)
        }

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
        rawPath: String? = null,
    ): LiveMatchArguments? =
        when (binding) {
            LiveBinding.Open0 -> LiveMatchArguments.Open0(route.pathAddr, route.openFlags, route.openMode)
            LiveBinding.Openat0 ->
                if (route.syscall == Syscall.OPENAT) {
                    LiveMatchArguments.Openat0(NativeConstants.AT_FDCWD, route.pathAddr, route.openFlags, route.openMode)
                } else {
                    null
                }
            LiveBinding.FisOpen0, LiveBinding.FosOpen0, LiveBinding.RafOpen0 ->
                rawPath?.let { path ->
                    LiveMatchArguments.PathDigest(
                        binding = binding,
                        pathSha256 = MessageDigest.getInstance("SHA-256").digest(path.toByteArray(Charsets.UTF_8)),
                        flagsBits = route.openFlags,
                        modeBits = route.openMode,
                    )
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
