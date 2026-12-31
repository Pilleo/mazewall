package dev.mazewall.sim

import java.util.ArrayDeque

/**
 * Simulated kernel notification matching Linux `struct seccomp_notif`.
 */
public class SimNotif(
    public val id: Long,
    public val pid: Int,
    public val arch: Int,
    public val nr: Int,
    public val args: LongArray = LongArray(6),
    public var killed: Boolean = false,
    public var replied: Boolean = false,
) {
    public var dequeued: Boolean = false
}

/**
 * Terminal reply recorded by [SimulatedLinuxKernel] for a notification.
 */
public data class SimReply(
    val id: Long,
    val value: Long,
    val error: Int,
    val flags: Int,
    val injectedFd: Int = -1,
)

/**
 * Sealed kernel descriptor table entry owned by [SimulatedLinuxKernel].
 */
public sealed interface SimulatedFd {
    public val rawFd: Int

    public class UnixServerSocket(
        override val rawFd: Int,
        public val path: String,
    ) : SimulatedFd {
        public var readable: Boolean = false
    }

    public class UnixStreamSocket(
        override val rawFd: Int,
    ) : SimulatedFd {
        public val readQueue: ArrayDeque<Byte> = ArrayDeque()
        public val pendingReceivedFds: ArrayDeque<Int> = ArrayDeque()
        public var writable: Boolean = true
        public var peerClosed: Boolean = false
        public var errorMask: Int = 0
    }

    public class SeccompNotifListener(
        override val rawFd: Int,
    ) : SimulatedFd {
        public val pending: ArrayDeque<SimNotif> = ArrayDeque()
        public val inFlight: LinkedHashMap<Long, SimNotif> = LinkedHashMap()
        public val replies: MutableList<SimReply> = ArrayList()
        public val dequeuedNotifs: MutableList<SimNotif> = ArrayList()
        public var nonBlocking: Boolean = false
        public var producerExited: Boolean = false
        public var nextTraceeFd: Int = 100
        public var einvalCount: Int = 0
        public var doubleReplyCount: Int = 0
    }

    public class EventFd(
        override val rawFd: Int,
        initialCounter: Long = 0L,
    ) : SimulatedFd {
        public var counter: Long = initialCounter
        public var nonBlocking: Boolean = true
        public var errorMask: Int = 0
    }

    public class PidFd(
        override val rawFd: Int,
        public val pid: Int,
    ) : SimulatedFd {
        public var exited: Boolean = false
    }

    public class RegularFile(
        override val rawFd: Int,
        public val label: String = "sim-file",
    ) : SimulatedFd
}
