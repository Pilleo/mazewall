// @ref: docs/architecture/portals.md
package dev.mazewall.portal.wire

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalContainmentPolicy
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

/** Tracks a single broker-side auxiliary descriptor attached to an outbound portal request. */
@MazewallInternal
@OptIn(MazewallExperimental::class)
public data class PortalAuxiliaryEntry(
    public val blob: PortalBlob,
    public val owned: Boolean,
)

/**
 * Coordinates worker-side lifetime of auxiliary `PortalBlob` wrappers created while decoding
 * one request so every `PROT_READ` mapping is unmapped deterministically before the worker
 * closes its adopted `Capability.ReadFd` descriptors.
 */
@MazewallInternal
@OptIn(MazewallExperimental::class)
public object PortalAuxiliaryDescriptors {
    private val activeScope: ScopedValue<WorkerScope> = ScopedValue.newInstance()

    @Volatile
    private var devBlobDirectory: Path? = null

    internal val isLinuxHost: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @MazewallInternal
    public fun enableDevBlobDirectory(directory: Path) {
        PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly)
        devBlobDirectory = directory.toAbsolutePath().toRealPath()
    }

    @MazewallInternal
    public fun clearDevBlobDirectory() {
        devBlobDirectory = null
    }

    @MazewallInternal
    public class WorkerScope internal constructor(
        internal val supportsFdTransfer: Boolean = true,
        internal val devBlobDir: Path? = if (!supportsFdTransfer) devBlobDirectory else null,
    ) {
        private val lock = Any()
        private val opened = ArrayList<PortalBlob>()
        private var outboundSlot: Capability.ReadFd? = null
        private var outboundClaimed: Boolean = false

        internal fun register(blob: PortalBlob) {
            synchronized(lock) {
                opened.add(blob)
            }
        }

        internal fun bindOutboundSlot(slot: Capability.ReadFd) {
            synchronized(lock) {
                check(outboundSlot == null) { "outbound PortalBlob slot already bound for this dispatch" }
                outboundSlot = slot
            }
        }

        internal fun tryClaimOutboundSlot(): Capability.ReadFd? =
            synchronized(lock) {
                val slot = outboundSlot ?: return null
                if (outboundClaimed) return null
                outboundClaimed = true
                slot
            }

        internal fun wasOutboundSlotClaimed(): Boolean = synchronized(lock) { outboundClaimed }

        /** Closes every tracked [PortalBlob] and returns any merged failure without throwing. */
        public fun closeOutcome(): Throwable? {
            val snapshot =
                synchronized(lock) {
                    if (opened.isEmpty()) return null
                    opened.toList().also { opened.clear() }
                }
            val retirement = ResourceRetirement()
            for (blob in snapshot) {
                retirement.attempt { blob.close() }
            }
            return retirement.finishFailure()
        }

        public fun close() {
            closeOutcome()?.let { throw it }
        }
    }

    public fun openWorkerScope(): WorkerScope = WorkerScope(supportsFdTransfer = true)

    public fun openWorkerScope(supportsFdTransfer: Boolean): WorkerScope = WorkerScope(supportsFdTransfer = supportsFdTransfer)

    internal fun isInsideWorkerScope(): Boolean = activeScope.isBound

    internal fun currentScopeOrNull(): WorkerScope? = if (activeScope.isBound) activeScope.get() else null

    public fun <T> withScope(
        scope: WorkerScope,
        action: () -> T,
    ): T = ScopedValue.where(activeScope, scope).call<T, Throwable>(action)

    public fun registerIfScoped(blob: PortalBlob): Boolean {
        if (!activeScope.isBound) return false
        activeScope.get().register(blob)
        return true
    }

    public fun closeTemporary(auxiliary: List<PortalAuxiliaryEntry>) {
        if (auxiliary.isEmpty()) return
        val retirement = ResourceRetirement()
        for (entry in auxiliary) {
            if (entry.owned) {
                retirement.attempt { entry.blob.close() }
            }
        }
        retirement.finish()
    }

    public fun closeTemporarySafely(
        auxiliary: List<PortalAuxiliaryEntry>,
        primary: Throwable,
    ) {
        if (auxiliary.isEmpty()) return
        val retirement = ResourceRetirement()
        for (entry in auxiliary) {
            if (entry.owned) {
                retirement.attempt { entry.blob.close() }
            }
        }
        val secondary = retirement.finishFailure()
        if (secondary != null && secondary !== primary) {
            primary.addSuppressed(secondary)
        }
    }

    internal fun closeDevTempFiles(paths: List<Path>) {
        if (paths.isEmpty()) return
        val retirement = ResourceRetirement()
        for (path in paths) {
            retirement.attempt { val _ = Files.deleteIfExists(path) }
        }
        retirement.finish()
    }

    internal fun closeDevTempFilesSafely(
        paths: List<Path>,
        primary: Throwable,
    ) {
        if (paths.isEmpty()) return
        val retirement = ResourceRetirement()
        for (path in paths) {
            retirement.attempt { val _ = Files.deleteIfExists(path) }
        }
        val secondary = retirement.finishFailure()
        if (secondary != null && secondary !== primary) {
            primary.addSuppressed(secondary)
        }
    }
}
