@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class LeakedThreadInfo(
    val id: Long,
    val name: String,
    val isDaemon: Boolean,
    val state: Thread.State,
    val stackTrace: List<StackTraceElement>,
)

/**
 * Snapshots surviving platform threads before and after an `IoBoundarySpec` scope.
 *
 * Uses `Thread.getAllStackTraces()` under [InternalSnapshotGuard] so snapshotting never triggers
 * self-inflicted boundary violations. Excludes JDK internal Virtual Thread carrier threads
 * (`jdk.internal.misc.CarrierThread`) so lazy VT carrier growth never causes false positives while
 * still catching leaked user `ForkJoinPool` workers. Parked/unmounted virtual threads are not
 * enumerated by the JVM `Thread.getAllStackTraces()` API.
 */
internal object ThreadLeakSnapshot {
    private const val SYNTHETIC_SYSCALL_NUMBER = -1
    private const val VT_CARRIER_CLASS_NAME = "jdk.internal.misc.CarrierThread"

    private val JVM_GLOBAL_HOUSEKEEPING_REGEX: Regex =
        Regex(
            "^(ForkJoinPool\\.commonPool-worker-[0-9]+|VirtualThread-unparker|" +
                "MasterPoller|Read-Poller(-[0-9]+)?|Write-Poller(-[0-9]+)?|" +
                "Common-Cleaner|Cleaner-[0-9]+|process reaper.*|" +
                "Keep-Alive-Timer|Keep-Alive-SocketCleaner|DestroyJavaVM|" +
                "Attach Listener|Notification Thread|Signal Dispatcher|Reference Handler|Finalizer|" +
                "C1 CompilerThread.*|C2 CompilerThread.*|" +
                "G1 .*|GC Thread.*|ZGC.*|Shenandoah.*|JFR .*|" +
                "VM Thread.*|VM Periodic Task Thread|Service Thread|Monitor Deflation Thread|" +
                "mazewall-.*|TestSupervisorDaemon.*)$",
        )

    fun captureThreadIds(): Set<Long> =
        InternalSnapshotGuard.guarded {
            val all = Thread.getAllStackTraces().keys
            val out = HashSet<Long>(all.size)
            for (thread in all) {
                if (thread.isAlive && !thread.isVirtual && !isVirtualThreadCarrier(thread)) {
                    out.add(thread.threadId())
                }
            }
            out
        }

    fun findLeakedThreads(
        beforeIds: Set<Long>,
        nonDaemonOnly: Boolean,
        excludeRegex: Regex?,
    ): List<LeakedThreadInfo> =
        InternalSnapshotGuard.guarded {
            val snapshot = Thread.getAllStackTraces()
            val candidates = ArrayList<LeakedThreadInfo>(snapshot.size)
            for ((thread, frames) in snapshot) {
                if (
                    thread.isAlive &&
                    !thread.isVirtual &&
                    thread.state != Thread.State.TERMINATED &&
                    !isVirtualThreadCarrier(thread)
                ) {
                    candidates +=
                        LeakedThreadInfo(
                            id = thread.threadId(),
                            name = thread.name,
                            isDaemon = thread.isDaemon,
                            state = thread.state,
                            stackTrace = frames.toList(),
                        )
                }
            }
            filterLeakedThreads(beforeIds, candidates, nonDaemonOnly, excludeRegex)
        }

    private fun isVirtualThreadCarrier(thread: Thread): Boolean = thread.javaClass.name == VT_CARRIER_CLASS_NAME

    internal fun filterLeakedThreads(
        beforeIds: Set<Long>,
        candidates: List<LeakedThreadInfo>,
        nonDaemonOnly: Boolean,
        excludeRegex: Regex?,
    ): List<LeakedThreadInfo> =
        candidates
            .filter { info ->
                info.id !in beforeIds &&
                    info.state != Thread.State.TERMINATED &&
                    (!nonDaemonOnly || !info.isDaemon) &&
                    !isBuiltInHousekeeping(info.name) &&
                    (excludeRegex == null || !excludeRegex.matches(info.name))
            }.sortedWith(compareBy<LeakedThreadInfo> { it.name }.thenBy { it.id })

    internal fun isBuiltInHousekeeping(name: String): Boolean = JVM_GLOBAL_HOUSEKEEPING_REGEX.matches(name) || LiveStackCorrelator.isHousekeepingComm(name)

    fun buildLeakViolation(
        info: LeakedThreadInfo,
        scopeName: String,
    ): KernelViolation =
        KernelViolation(
            rule = ViolationRule.THREAD_LEAK_DETECTED,
            syscallName = "scope-close",
            syscallNumber = SYNTHETIC_SYSCALL_NUMBER,
            thread =
                ViolationThread(
                    tid = 0,
                    logicalThreadId = info.id,
                    threadName = info.name,
                    isVirtualThread = false,
                ),
            timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
            fdMetadata = null,
            detail =
                "Thread '${info.name}' (id=${info.id}, daemon=${info.isDaemon}, state=${info.state}) " +
                    "remained alive after scope '$scopeName' closed",
            stackTrace = info.stackTrace,
        )
}
