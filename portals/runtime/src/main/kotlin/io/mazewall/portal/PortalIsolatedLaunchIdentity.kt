package io.mazewall.portal

import java.util.UUID

/** Expected identity supplied by the authenticated launch service, outside the worker channel. */
internal data class PortalIsolatedLaunchIdentity(
    val launchId: UUID,
    val brokerVisiblePid: Long,
) {
    init {
        require(brokerVisiblePid > 0) { "invalid broker-visible worker PID" }
    }

    fun recordFields(): String = "launchId=$launchId\nbrokerVisiblePid=$brokerVisiblePid\n"
}
