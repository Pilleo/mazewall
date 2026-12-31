package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.wire.PortalMethod

/** Consolidated reserved negative wire IDs for broker/worker internal protocol frames. */
@MazewallInternal
public object PortalInternalMethods {
    public val PARENT_AUTHORIZATION: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE)
    public val WORKER_READY: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 1)
    public val ISOLATED_LAUNCH_REQUEST: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 2)
    public val ISOLATED_LAUNCH_RECEIPT: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 3)
    public val RAW_INVOKE: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 4)
    public val INHERITED_FD_BOOT_READY: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 5)
    public val NATIVE_TEST_MMAP_WX_PROBE: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 6)
    public val NATIVE_TEST_ISOLATE_STATIC_SENTINEL: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 7)
    public val NATIVE_TEST_ISOLATE_EXCEPTION: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 8)
    public val HANDLE_RELEASE: PortalMethod.Generated = PortalMethod.Generated(Int.MIN_VALUE + 9)
}
