@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal.codegen.testapi

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob

public interface OutboundBlobService {
    public fun produce(size: Int): PortalBlob

    public fun echo(input: PortalBlob): PortalBlob

    public fun withGrant(
        tag: String,
        fd: Capability.ReadFd,
    ): PortalBlob
}
