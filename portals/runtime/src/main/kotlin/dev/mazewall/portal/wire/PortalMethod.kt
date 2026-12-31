package dev.mazewall.portal.wire

import dev.mazewall.platform.lifecycle.MazewallInternal

/** A portal operation with an explicitly owned on-wire method id. */
@MazewallInternal
public sealed class PortalMethod(
    public val wire: Int,
) {
    @MazewallInternal
    public data object Echo : PortalMethod(1)

    @MazewallInternal
    public data object Checksum : PortalMethod(2)

    @MazewallInternal
    public data object Sleep : PortalMethod(LAST_BUILTIN_METHOD_ID)

    /** A stable code-generated service method; builtin ids remain reserved. */
    @MazewallInternal
    public data class Generated public constructor(
        public val generatedWire: Int,
    ) : PortalMethod(generatedWire) {
        init {
            require(generatedWire !in FIRST_BUILTIN_METHOD_ID..LAST_BUILTIN_METHOD_ID) {
                "generated portal method id $generatedWire is reserved"
            }
        }
    }

    @MazewallInternal
    public companion object {
        private const val FIRST_BUILTIN_METHOD_ID = 1
        private const val LAST_BUILTIN_METHOD_ID = 3

        @JvmStatic
        public fun fromWire(wire: Int): PortalMethod =
            when (wire) {
                Echo.wire -> Echo
                Checksum.wire -> Checksum
                Sleep.wire -> Sleep
                else -> Generated(wire)
            }
    }
}
