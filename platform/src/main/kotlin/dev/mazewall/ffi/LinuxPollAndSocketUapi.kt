package dev.mazewall.ffi

import dev.mazewall.platform.lifecycle.MazewallInternal

/** Closed classification of `poll(2)` `revents` bits for a descriptor. */
@MazewallInternal
public sealed interface PollReadiness {
    @MazewallInternal
    public data object Ready : PollReadiness

    @MazewallInternal
    public data object Hangup : PollReadiness

    @MazewallInternal
    public data object Fatal : PollReadiness

    @MazewallInternal
    public data object Idle : PollReadiness

    @MazewallInternal
    public data object Unexpected : PollReadiness

    @MazewallInternal
    public companion object {
        private val FATAL_MASK: Int = NativeConstants.POLLERR.toInt() or NativeConstants.POLLNVAL.toInt()
        private val HANGUP_MASK: Int = NativeConstants.POLLHUP.toInt()
        private val READ_MASK: Int = NativeConstants.POLLIN.toInt()

        /** Classifies [revents] relative to [expectedEvents]; fatal errors take precedence over hangup and readiness. */
        public fun classify(
            revents: Int,
            expectedEvents: Int,
        ): PollReadiness {
            val expectsRead = expectedEvents == READ_MASK
            val readableHangup = expectsRead && (revents and READ_MASK) != 0
            return when {
                revents == 0 -> Idle
                (revents and FATAL_MASK) != 0 -> Fatal
                readableHangup -> Ready
                (revents and HANGUP_MASK) != 0 -> Hangup
                (revents and expectedEvents) != 0 -> Ready
                else -> Unexpected
            }
        }
    }
}

/** `epoll_ctl(2)` operation codes. */
@MazewallInternal
public enum class EpollCtlOp(
    public val code: Int,
) {
    ADD(NativeConstants.EPOLL_CTL_ADD),
    DEL(NativeConstants.EPOLL_CTL_DEL),
    MOD(NativeConstants.EPOLL_CTL_MOD),
}

/** Closed result of probing Linux Landlock ABI support via `landlock_create_ruleset(NULL, 0, VERSION)`. */
@MazewallInternal
public sealed interface LandlockAbi {
    @MazewallInternal
    public data class Unsupported(
        public val errno: Int,
    ) : LandlockAbi

    @MazewallInternal
    public data class Supported(
        public val version: Int,
    ) : LandlockAbi {
        /** `struct landlock_ruleset_attr` layout tier accepted by this kernel ABI. */
        @MazewallInternal
        public enum class AttrTier {
            V1,
            V4,
            V6,
        }

        public val attrTier: AttrTier
            get() =
                when {
                    version >= ABI_V6 -> AttrTier.V6
                    version >= ABI_V4 -> AttrTier.V4
                    else -> AttrTier.V1
                }

        public val supportsRefer: Boolean get() = version >= ABI_V2
        public val supportsTruncate: Boolean get() = version >= ABI_V3
        public val supportsNetwork: Boolean get() = version >= ABI_V4
        public val supportsIoctlDev: Boolean get() = version >= ABI_V5
        public val supportsScope: Boolean get() = version >= ABI_V6
        public val supportsTsync: Boolean get() = version >= ABI_V8
    }

    @MazewallInternal
    public companion object {
        private const val ABI_V2: Int = 2
        private const val ABI_V3: Int = 3
        private const val ABI_V4: Int = 4
        private const val ABI_V5: Int = 5
        private const val ABI_V6: Int = 6
        private const val ABI_V8: Int = 8

        /** Converts a raw `landlock_create_ruleset` version probe result and captured [errno] into [LandlockAbi]. */
        public fun fromProbe(
            rawResult: Int,
            errno: Int,
        ): LandlockAbi = if (rawResult > 0) Supported(rawResult) else Unsupported(errno)
    }
}

/** Closed classification of Linux socket address families (`AF_*`). */
@MazewallInternal
public sealed interface SocketFamily {
    @MazewallInternal
    public data object Unspec : SocketFamily

    @MazewallInternal
    public data object Unix : SocketFamily

    @MazewallInternal
    public data object Inet : SocketFamily

    @MazewallInternal
    public data object Inet6 : SocketFamily

    @MazewallInternal
    public data object Netlink : SocketFamily

    @MazewallInternal
    public data class Unknown(
        public val rawFamily: Int,
    ) : SocketFamily

    @MazewallInternal
    public companion object {
        public fun fromRaw(rawFamily: Int): SocketFamily =
            when (rawFamily) {
                NativeConstants.AF_UNSPEC -> Unspec
                NativeConstants.AF_UNIX -> Unix
                NativeConstants.AF_INET -> Inet
                NativeConstants.AF_INET6 -> Inet6
                NativeConstants.AF_NETLINK -> Netlink
                else -> Unknown(rawFamily)
            }
    }
}

/** Closed classification of Linux socket communication semantics (`SOCK_*` base type). */
@MazewallInternal
public sealed interface SocketSemantics {
    @MazewallInternal
    public data object Stream : SocketSemantics

    @MazewallInternal
    public data object Datagram : SocketSemantics

    @MazewallInternal
    public data object Raw : SocketSemantics

    @MazewallInternal
    public data object Seqpacket : SocketSemantics

    @MazewallInternal
    public data class Unknown(
        public val rawType: Int,
    ) : SocketSemantics

    @MazewallInternal
    public companion object {
        public fun fromRaw(rawType: Int): SocketSemantics =
            when (rawType) {
                NativeConstants.SOCK_STREAM -> Stream
                NativeConstants.SOCK_DGRAM -> Datagram
                NativeConstants.SOCK_RAW -> Raw
                NativeConstants.SOCK_SEQPACKET -> Seqpacket
                else -> Unknown(rawType)
            }
    }
}

/** Decoded `socket(2)` type integer separated into base semantics, known modifier flags, and unknown bits. */
@MazewallInternal
public data class DecodedSocketType(
    public val semantics: SocketSemantics,
    public val nonBlock: Boolean,
    public val cloexec: Boolean,
    public val unknownFlagBits: Int,
) {
    @MazewallInternal
    public companion object {
        private const val BASE_TYPE_MASK: Int = 0xFF
        private const val KNOWN_FLAGS_MASK: Int = NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC

        public fun decode(rawSocketType: Int): DecodedSocketType {
            val baseType = rawSocketType and BASE_TYPE_MASK
            val flagBits = rawSocketType and BASE_TYPE_MASK.inv()
            return DecodedSocketType(
                semantics = SocketSemantics.fromRaw(baseType),
                nonBlock = (flagBits and NativeConstants.SOCK_NONBLOCK) != 0,
                cloexec = (flagBits and NativeConstants.SOCK_CLOEXEC) != 0,
                unknownFlagBits = flagBits and KNOWN_FLAGS_MASK.inv(),
            )
        }
    }
}

/** `shutdown(2)` `how` modes. */
@MazewallInternal
public enum class SocketShutdownMode(
    public val how: Int,
) {
    READ(NativeConstants.SHUT_RD),
    WRITE(NativeConstants.SHUT_WR),
    READ_WRITE(NativeConstants.SHUT_RDWR),
}
