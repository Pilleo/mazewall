package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.memory.ManagedSegment

internal typealias SeccompNotification = io.mazewall.platform.seccomp.SeccompNotification

internal interface SeccompNotificationParser {
    fun readNotif(notif: ManagedSegment): SeccompNotification
}

internal object RealSeccompNotificationParser : SeccompNotificationParser {
    override fun readNotif(notif: ManagedSegment): SeccompNotification {
        return io.mazewall.platform.seccomp.SeccompNotifications
            .read(notif)
    }
}
