@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.internal.supervisor.HelperPurpose
import dev.mazewall.enforcer.internal.supervisor.LiveAuthorizationVerdict
import dev.mazewall.enforcer.internal.supervisor.LiveObservationProtocol
import dev.mazewall.enforcer.internal.supervisor.LiveObservationRequest
import dev.mazewall.enforcer.internal.supervisor.ParsedLiveOpen
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.internal.CorridorCapability
import dev.mazewall.ffi.enforcer.internal.LiveWriteOpenPolicy
import dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.engine.LiveArgumentMatch
import dev.mazewall.platform.engine.LiveBinding
import dev.mazewall.platform.engine.LiveMatchArguments
import dev.mazewall.platform.engine.LiveSnapshot
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.TaskLease
import dev.mazewall.platform.engine.matchLiveArguments
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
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
        val target = if (argsMatch) resolveAuthorizedTarget(route, rawPath, ctx.bootstrap.matchingCorridorCapabilities(first), ctx.plan) else null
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

    internal fun resolveAuthorizedTarget(
        route: ParsedLiveOpen,
        rawPath: String,
        capabilities: List<CorridorCapability>,
        plan: PreparedHelperReadPlan,
    ): LiveReadTarget? {
        val readTarget = if (LiveWriteOpenPolicy.isAllowedReadOpenFlags(route.openFlags)) plan.resolveLiveRead(rawPath) else null
        val writeTarget =
            if (plan.writeRootPath != null && LiveWriteOpenPolicy.isAllowedWriteOpenFlags(route.openFlags)) {
                plan.resolveLiveWrite(rawPath)
            } else {
                null
            }
        val appendOnlyFlagsOk = LiveWriteOpenPolicy.isAllowedAppendOnlyWriteOpenFlags(route.openFlags)
        return capabilities.firstNotNullOfOrNull { capability ->
            capabilityTarget(capability, readTarget, writeTarget, appendOnlyFlagsOk)
        }
    }

    private fun capabilityTarget(
        capability: CorridorCapability,
        readTarget: LiveReadTarget?,
        writeTarget: LiveReadTarget?,
        appendOnlyFlagsOk: Boolean,
    ): LiveReadTarget? =
        when (capability.access) {
            LiveCorridorAccess.READ ->
                readTarget?.takeIf { capabilityAuthorizesRead(capability, it) }
            LiveCorridorAccess.WRITE ->
                writeTarget?.takeIf { suffixMatchesAnyPrefix(it.suffix, capability.pathPrefixes) }
            LiveCorridorAccess.APPEND_ONLY ->
                writeTarget?.takeIf { appendOnlyFlagsOk && suffixMatchesAnyPrefix(it.suffix, capability.pathPrefixes) }
        }

    private fun capabilityAuthorizesRead(
        capability: CorridorCapability,
        target: LiveReadTarget,
    ): Boolean =
        when (target.purpose) {
            HelperPurpose.RuntimeSupport -> capability.pathPrefixes.isEmpty()
            HelperPurpose.Application -> suffixMatchesAnyPrefix(target.suffix, capability.pathPrefixes)
            HelperPurpose.ApplicationWrite -> false
        }

    internal fun suffixMatchesAnyPrefix(
        suffix: String,
        pathPrefixes: List<String>,
    ): Boolean {
        if (pathPrefixes.isEmpty()) return true
        return pathPrefixes.any { prefix ->
            if (prefix.endsWith('/')) {
                suffix.startsWith(prefix)
            } else {
                suffix == prefix
            }
        }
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
