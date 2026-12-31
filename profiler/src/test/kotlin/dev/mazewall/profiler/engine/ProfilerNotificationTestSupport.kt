package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/**
 * Drives one notification through the production reactor path ([ProfilerSessionHandler.beginNotification])
 * until its single terminal reply has been sent, then returns the reported [NotifResult].
 *
 * The handler's preparation must be completed locally (see [directProfilerPreparation]); a stalled
 * control exchange fails through the notification [timeoutMillis] exactly as the reactor would.
 */
context(arena: NativeArena)
internal fun ProfilerSessionHandler.driveNotification(
    notif: ManagedSegment,
    resp: ManagedSegment,
    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    timeoutMillis: Long = DEFAULT_DRIVE_TIMEOUT_MILLIS,
): NotifResult {
    val hardStop = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis + DRIVE_GRACE_MILLIS)
    return beginNotification(notif, resp, listenerFd, socketFd, Deadline.afterMillis(timeoutMillis)).retireAfter { work ->
        val wakeups = Semaphore(0)
        work.bindCompletionWakeup { wakeups.release() }
        while (true) {
            when (val progress = work.poll()) {
                NotificationProgress.Await -> {
                    check(System.nanoTime() < hardStop) { "Notification did not reach a terminal reply" }
                    wakeups.tryAcquire(POLL_SLICE_MILLIS, TimeUnit.MILLISECONDS)
                }
                is NotificationProgress.Ready -> {
                    progress.onReply(progress.reply())
                    return@retireAfter progress.result
                }
            }
        }
        @Suppress("UNREACHABLE_CODE")
        error("unreachable")
    }
}

/** Records every event resolved by [delegate] so tests can assert the evidence handed to the listener. */
internal class RecordingPreparation(
    private val delegate: ProfilerPreparation,
) : ProfilerPreparation {
    val events: MutableList<SyscallEvent<SyscallEventState.Resolved>> = CopyOnWriteArrayList()

    override fun submit(
        notification: SeccompNotification,
        syscallName: String,
    ): ProfilerPreparationJob = delegate.submit(notification, syscallName).also { job -> job.result.thenAccept { events.add(it) } }
}

/** Writes the notification fields the handler parses. */
internal fun ManagedSegment.fillNotification(
    id: Long = 123L,
    pid: Int = 456,
    nr: Int = 2,
    args: List<Long> = listOf(0x1000L),
) {
    writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, id)
    writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, pid)
    writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, nr)
    args.forEachIndexed { index, value -> writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + index * Long.SIZE_BYTES, value) }
}

private const val DEFAULT_DRIVE_TIMEOUT_MILLIS = 5_000L
private const val DRIVE_GRACE_MILLIS = 2_000L
private const val POLL_SLICE_MILLIS = 5L
