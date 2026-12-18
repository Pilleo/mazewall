package io.mazewall.portal

/** Consolidated reserved negative wire IDs for broker/worker internal protocol frames. */
internal object PortalInternalMethods {
    val PARENT_AUTHORIZATION: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE)
    val WORKER_READY: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 1)
    val ISOLATED_LAUNCH_REQUEST: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 2)
    val ISOLATED_LAUNCH_RECEIPT: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 3)
    val RAW_INVOKE: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 4)
}
