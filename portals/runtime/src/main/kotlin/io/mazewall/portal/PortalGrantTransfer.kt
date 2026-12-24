package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal

/** Requires a direct inbound ReadFd slot to carry this configured grant root. */
@Target(AnnotationTarget.VALUE_PARAMETER)
@Retention(AnnotationRetention.RUNTIME)
public annotation class PortalGrantFrom(
    val root: String,
)

/** Generated host-side root selector for a typed operation. */
public class PortalReadRoot<R : Any>
    @MazewallInternal
    constructor(
    id: String,
) {
        internal val id: PortalGrantRootId = PortalGrantRootId(id)
    }

/** Owns the same descriptor as [asReadFd], with an invariant host-side root type. */
public class PortalReadGrant<R : Any> internal constructor(
    private val grant: Capability.ReadFd,
) : AutoCloseable {
    public fun asReadFd(): Capability.ReadFd = grant

    override fun close(): Unit = grant.close()
}
