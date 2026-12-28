// @ref: docs/architecture/portals.md
package io.mazewall.portal

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.portal.internal.PortalProtocolViolationContext

/**
 * Reports a host-detected semantic protocol violation inside an active broker decode/verification
 * or callback frame so the compromised worker is quarantined and retired **before** release.
 *
 * Calling [report] outside an active broker frame fails closed with [IllegalStateException].
 */
@MazewallExperimental
public object PortalProtocolViolation {
    @JvmStatic
    public fun report(reason: String) {
        require(reason.isNotBlank()) { "protocol violation reason must not be blank" }
        PortalProtocolViolationContext.report(reason)
    }
}
