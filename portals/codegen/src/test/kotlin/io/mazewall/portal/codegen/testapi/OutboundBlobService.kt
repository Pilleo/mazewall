@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.portal.codegen.testapi

import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob

public interface OutboundBlobService {
    public fun produce(size: Int): PortalBlob

    public fun echo(input: PortalBlob): PortalBlob

    public fun withGrant(
        tag: String,
        fd: Capability.ReadFd,
    ): PortalBlob
}
