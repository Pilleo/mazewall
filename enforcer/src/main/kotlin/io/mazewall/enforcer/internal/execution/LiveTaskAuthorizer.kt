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

    private class AuthorizationContext(
        val tid: Tid,
        val lease: TaskLease,
        val bootstrap: OwnedStackScopingBootstrap,
        val plan: PreparedHelperReadPlan,
        val native: NativeEngine,
        val secondSnapshot: (TaskLease, LiveSnapshot) -> LiveSnapshot?,
        val isCurrent: () -> Boolean,
    )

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
        val rawPath = if (route != null && first != null) readTraceePath(native, Tid(request.tid), route.pathAddr) else null
        return if (route == null || first == null || rawPath == null) {
            LiveAuthorizationVerdict.Deny
        } else {
            val ctx = AuthorizationContext(Tid(request.tid), lease, bootstrap, plan, native, secondSnapshot, isCurrent)
            authorizeMatched(route, first, rawPath, ctx)
        }
    }

    private fun authorizeMatched(
        route: ParsedLiveOpen,
        first: LiveSnapshot,
        rawPath: String,
        ctx: AuthorizationContext,
    ): LiveAuthorizationVerdict {
        val expectedArgs = matchArgumentsFor(first.binding, route, rawPath)
        val argsMatch = expectedArgs != null && matchLiveArguments(ctx.lease, first, expectedArgs) == LiveArgumentMatch.Match
        val target = if (argsMatch) resolveAuthorizedTarget(route, rawPath, ctx.bootstrap.corridorAccessesFor(first), ctx.plan) else null
        return if (expectedArgs != null && target != null) {
            finalizeAuthorization(route, first, rawPath, expectedArgs, target, ctx)
        } else {
            LiveAuthorizationVerdict.Deny
        }
    }

    private fun finalizeAuthorization(
        route: ParsedLiveOpen,
        first: LiveSnapshot,
        rawPath: String,
        expectedArgs: LiveMatchArguments,
        target: LiveReadTarget,
        ctx: AuthorizationContext,
    ): LiveAuthorizationVerdict {
        val narrowed = isTargetNarrowed(target.purpose, route, ctx.tid, rawPath, first, ctx.bootstrap)
        val revalidated = if (narrowed) ctx.secondSnapshot(ctx.lease, first) else null
        val revalidatedOk = isRevalidatedMatch(ctx.lease, first, revalidated, expectedArgs, ctx.isCurrent)
        val pathStable = !isPathDigestBinding(first.binding) || readTraceePath(ctx.native, ctx.tid, route.pathAddr) == rawPath
        return if (revalidatedOk && pathStable) {
            val authorizedMode = if (target.purpose == HelperPurpose.ApplicationWrite) route.openMode and LiveWriteOpenPolicy.MAX_CREATE_MODE else 0
            LiveAuthorizationVerdict.AuthorizeRead(
                target.purpose,
                target.index,
                target.suffix,
                route.openFlags,
                first.invocation.value,
                first.publication.value,
                openMode = authorizedMode,
            )
        } else {
            LiveAuthorizationVerdict.Deny
        }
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
