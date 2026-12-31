package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.memory.ManagedSegment

internal typealias SeccompNotification = dev.mazewall.platform.seccomp.SeccompNotification

internal interface SeccompNotificationParser {
    fun readNotif(notif: ManagedSegment): SeccompNotification
}

internal object RealSeccompNotificationParser : SeccompNotificationParser {
    override fun readNotif(notif: ManagedSegment): SeccompNotification {
        return dev.mazewall.platform.seccomp.SeccompNotifications
            .read(notif)
    }
}
