@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.kernelhound.spi

import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.RegularFileIdentity
import dev.mazewall.kernelhound.internal.testing.GrantedDescriptorSupport
import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEffectRules
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.PortalExecutionDomain
import dev.mazewall.kernelhound.internal.testing.PortalTwoDomainSupport
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

/** Narrow snapshot of one scope-attributed syscall passed to [ObservationSink]. */
@MazewallInternal
public data class ObservedSyscallEvent(
    public val notifId: Long,
    public val syscall: Syscall,
    public val pathOperand: String?,
    public val secondaryPathOperand: String?,
    public val fdPath: String?,
    public val peer: NetworkEndpoint?,
    public val openFlags: Long?,
    public val openFlagsUnreadable: Boolean,
    public val hasPathWriteIntent: Boolean,
    public val socketDomainRaw: Int,
    public val sockTypeRaw: Int,
    public val socketpairDomain: Int,
    public val socketpairType: Int,
    public val stackProvider: () -> List<StackTraceElement>,
)

/** Narrow TOCTOU-safe observation sink implemented by `:kernelhound-sbob`. */
@MazewallInternal
public interface ObservationSink {
    public fun record(event: ObservedSyscallEvent)

    public fun hasPending(notifId: Long): Boolean

    public fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean = false,
    )

    public fun onInspectionExpired(notifId: Long)
}

/** Narrow two-domain classification passed from `:kernelhound-portals` to core execution. */
@MazewallInternal
public enum class TwoDomainKind {
    WORKER,
    HOST_CALLBACK,
}

/**
 * Narrow internal SPI exported exclusively to `dev.mazewall.kernelhound.sbob` and
 * `dev.mazewall.kernelhound.portals` via qualified JPMS export.
 */
@MazewallInternal
public object KernelHoundBridgeSpi {
    @JvmStatic
    public fun checkPlatformGate(policy: OnUnsupportedPlatform): Boolean = TestProfilerRuntime.checkPlatformGate(policy)

    @JvmStatic
    public fun checkLayer1ByteBudgetGate(policy: OnUnsupportedPlatform): Boolean = TestProfilerRuntime.checkLayer1ByteBudgetGate(policy)

    @JvmStatic
    public fun sanitizeAsciiText(raw: String): String = ViolationDiagnostics.sanitizeAsciiText(raw)

    @JvmStatic
    public fun <T> guarded(block: () -> T): T = InternalSnapshotGuard.guarded(block)

    @JvmStatic
    public fun fstatRegularDescriptorIdentity(
        fd: dev.mazewall.platform.fd.FileDescriptor<*, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership>,
        label: String,
    ): RegularFileIdentity =
        InternalSnapshotGuard.guarded {
            val native = LinuxNative.snapshot()
            GrantedDescriptorSupport.fstatRegularDescriptorIdentity(native, fd, label)
        }

    @JvmStatic
    public fun validateScratchDirectoryPrefixes(scratchDir: Path): Set<String> = GrantedDescriptorSupport.validateScratchDirectoryPrefixes(scratchDir)

    @JvmStatic
    public fun <T> executeWithObservationSink(
        spec: IoBoundarySpec,
        sink: ObservationSink,
        block: () -> T,
    ): T = IoBoundaryEvaluator.executeWithSink(spec, sink, block)

    @JvmStatic
    public fun <T> executeTwoDomain(
        workerSpec: IoBoundarySpec,
        hostCallbackSpec: IoBoundarySpec,
        activeHandleCount: () -> Int,
        forbidUnclosedPortalHandles: Boolean,
        block: () -> T,
    ): T? =
        PortalTwoDomainSupport.execute(
            workerSpec = workerSpec,
            hostCallbackSpec = hostCallbackSpec,
            activeHandleCount = activeHandleCount,
            forbidUnclosedPortalHandles = forbidUnclosedPortalHandles,
            block = block,
        )

    @JvmStatic
    public fun enterPortalCallback(logicalThreadId: Long) {
        PortalTwoDomainSupport.enterCallback(logicalThreadId)
    }

    @JvmStatic
    public fun exitPortalCallback(logicalThreadId: Long) {
        PortalTwoDomainSupport.exitCallback(logicalThreadId)
    }

    @JvmStatic
    public fun portalCallbackDepth(logicalThreadId: Long): Int = PortalTwoDomainSupport.callbackDepth(logicalThreadId)

    @JvmStatic
    public fun clearPortalCallbackDepthsForTest() {
        PortalTwoDomainSupport.clearCallbackDepthsForTest()
    }

    internal fun toObservedEvent(obs: IoSyscallObservation): ObservedSyscallEvent =
        ObservedSyscallEvent(
            notifId = obs.eventMeta.notifId,
            syscall = obs.syscall,
            pathOperand = obs.pathOperand,
            secondaryPathOperand = obs.secondaryPathOperand,
            fdPath = obs.fdMeta?.path,
            peer = obs.fdMeta?.peer,
            openFlags = obs.eventMeta.openFlags,
            openFlagsUnreadable = obs.eventMeta.openFlagsUnreadable,
            hasPathWriteIntent = obs.eventMeta.hasPathWriteIntent,
            socketDomainRaw =
                when (val family = IoBoundaryEffectRules.resolveSocketDomain(obs)) {
                    dev.mazewall.ffi.SocketFamily.Unspec -> 0
                    dev.mazewall.ffi.SocketFamily.Unix -> dev.mazewall.ffi.NativeConstants.AF_UNIX
                    dev.mazewall.ffi.SocketFamily.Inet -> dev.mazewall.ffi.NativeConstants.AF_INET
                    dev.mazewall.ffi.SocketFamily.Inet6 -> dev.mazewall.ffi.NativeConstants.AF_INET6
                    dev.mazewall.ffi.SocketFamily.Netlink -> dev.mazewall.ffi.NativeConstants.AF_NETLINK
                    is dev.mazewall.ffi.SocketFamily.Unknown -> family.rawFamily
                },
            sockTypeRaw = obs.eventMeta.sockType,
            socketpairDomain = obs.eventMeta.socketpairDomain,
            socketpairType = obs.eventMeta.socketpairType,
            stackProvider = { obs.eventMeta.stackProvider?.invoke() ?: obs.correlation.stackTrace },
        )

    internal fun toPortalExecutionDomain(kind: TwoDomainKind): PortalExecutionDomain =
        when (kind) {
            TwoDomainKind.WORKER -> PortalExecutionDomain.WORKER
            TwoDomainKind.HOST_CALLBACK -> PortalExecutionDomain.HOST_CALLBACK
        }
}
