package dev.mazewall.portal

import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.internal.PortalInvocationRetirement
import dev.mazewall.portal.internal.PortalOperationOwner
import dev.mazewall.portal.internal.ProcessBrokerReplyCalls
import dev.mazewall.portal.spi.PortalGrantProvenance

/** Non-owning borrowed view of a [ProcessBroker]; prevents callers from calling `close()`. */
internal class PortalBrokerHandle(
    private val delegate: ProcessBroker,
) {
    val operations: PortalOperationOwner get() = delegate.operations
    val replies: ProcessBrokerReplyCalls get() = delegate.replies

    fun openReadOnly(
        rootId: PortalGrantRootId,
        relative: String,
        provenance: PortalGrantProvenance?,
    ): Capability.ReadFd = delegate.openReadOnly(rootId, relative, provenance)

    fun health(baseline: PortalServiceHealth): PortalServiceHealth = delegate.health(baseline)

    fun diagnostics(): ExecutionDiagnostics = delegate.diagnostics()

    fun currentDeadline(): Deadline? = PortalInvocationRetirement.deadline(delegate)

    @OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)
    fun registerDeathListener(listener: java.util.function.Consumer<PortalDeathEvent>): AutoCloseable = delegate.registerDeathListener(listener)
}
