@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.ScopeHandle
import dev.mazewall.kernelhound.api.ScopeOptions
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior
import dev.mazewall.kernelhound.internal.scoped.ScopedBehaviorRunner

// @ref: docs/architecture/proposal-testing-profiler.md

internal class TcpScopeAccounting(
    val bytesDelta: Long,
    val unmeasurableReasons: List<String> = emptyList(),
)

internal object IoBoundaryLayer1Bridge {
    private const val HEX_RADIX = 16

    fun openHandleIfNeeded(
        spec: IoBoundarySpec,
        gate: () -> Boolean = { TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform) },
        begin: () -> ScopeHandle = {
            ScopedBehaviorRunner.beginScope(
                spec.scopeName,
                ScopeOptions.builder().excludeInJvmListeningSockets(false).build(),
                captureJfrAttribution = false,
            )
        },
    ): ScopeHandle? =
        if (spec.maxDbBytesTransferred == null || !gate()) {
            null
        } else {
            InternalSnapshotGuard.guarded(begin)
        }

    fun finishTcpScope(
        handle: ScopeHandle?,
        dbPorts: Set<Int>,
    ): TcpScopeAccounting =
        if (handle == null) {
            TcpScopeAccounting(0L)
        } else {
            accountTcpBill(InternalSnapshotGuard.guarded { handle.end() }, dbPorts)
        }

    fun accountTcpBill(
        bill: ScopedBillOfBehavior,
        dbPorts: Set<Int>,
    ): TcpScopeAccounting {
        var bytesDelta = 0L
        val unmeasurable = ArrayList<String>()
        for (effect in bill.effects) {
            when (effect) {
                is SbobEffect.TcpTransfer ->
                    if (dbPorts.isEmpty() || effect.remotePort in dbPorts) {
                        bytesDelta += effect.bytesDelta
                    }
                is SbobEffect.VanishedSocket ->
                    if (dbPorts.isEmpty() || effect.remotePort in dbPorts) {
                        val cookieHex =
                            effect.socketKey.soCookie
                                .toULong()
                                .toString(HEX_RADIX)
                        unmeasurable +=
                            "DB TCP socket ${effect.remoteHost}:${effect.remotePort} " +
                            "(cookie=0x$cookieHex, ino=${effect.socketKey.inode}) " +
                            "vanished mid-scope; byte transfer cannot be bounded (fail-closed)"
                    }
                is SbobEffect.IoUringActivity ->
                    unmeasurable +=
                        "Observed io_uring descriptor fd=${effect.fd} (${effect.kind}); " +
                        "Layer 1 TCP_INFO byte transfer cannot be bounded (fail-closed)"
            }
        }
        return TcpScopeAccounting(bytesDelta, unmeasurable)
    }
}
