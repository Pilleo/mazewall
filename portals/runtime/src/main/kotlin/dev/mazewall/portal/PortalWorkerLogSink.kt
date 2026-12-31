// @ref: docs/architecture/portals.md
package dev.mazewall.portal

/**
 * Broker-stamped live log record emitted by a portal worker's stdout/stderr drainer thread.
 *
 * [group], [workerPid], and [generation] are always populated by the host broker and can never
 * be spoofed by worker output.
 */
public data class PortalWorkerLogEntry(
    public val group: String,
    public val workerPid: Long,
    public val generation: String,
    public val level: System.Logger.Level,
    public val loggerName: String,
    public val message: String,
    public val droppedSinceLast: Long = 0L,
)

/**
 * Opt-in bounded sink receiving live, rate-limited, sanitized worker log entries on the host
 * broker's stdout/stderr drainer thread (never on the IPC `PortalChannel` / `PortalIo` path).
 *
 * Implementations must remain non-blocking and bounded; excess worker output is dropped with
 * aggregated [PortalWorkerLogEntry.droppedSinceLast] counters rather than backpressuring pipes.
 */
public fun interface PortalWorkerLogSink {
    public fun accept(entry: PortalWorkerLogEntry)

    public companion object {
        /** Default bounded adapter forwarding worker entries to a host [System.Logger]. */
        @JvmStatic
        @JvmOverloads
        public fun systemLogger(logger: System.Logger = System.getLogger("dev.mazewall.portal.worker")): PortalWorkerLogSink =
            PortalWorkerLogSink { entry ->
                val droppedSuffix = if (entry.droppedSinceLast > 0L) " (dropped=${entry.droppedSinceLast})" else ""
                logger.log(
                    entry.level,
                    "[group={0} pid={1} gen={2} log={3}] {4}{5}",
                    entry.group,
                    entry.workerPid,
                    entry.generation,
                    entry.loggerName,
                    entry.message,
                    droppedSuffix,
                )
            }
    }
}
