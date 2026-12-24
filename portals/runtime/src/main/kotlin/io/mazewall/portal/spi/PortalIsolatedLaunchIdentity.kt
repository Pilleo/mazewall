package io.mazewall.portal.spi
import io.mazewall.platform.lifecycle.MazewallInternal
import java.util.UUID

/** Expected identity supplied by the authenticated launch service, outside the worker channel. */
@MazewallInternal
public data class PortalIsolatedLaunchIdentity(
    public val launchId: UUID,
    public val brokerVisiblePid: Long,
) {
    init {
        require(brokerVisiblePid > 0) { "invalid broker-visible worker PID" }
    }

    public fun recordFields(): String = "launchId=$launchId\nbrokerVisiblePid=$brokerVisiblePid\n"
}
