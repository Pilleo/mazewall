// @ref: docs/architecture/portals.md
package dev.mazewall.portal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.portal.spi.PortalProtocolViolationScope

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
        PortalProtocolViolationScope.report(reason)
    }
}
