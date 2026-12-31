package dev.mazewall.portal

/**
 * Diagnostic snapshot captured when a portal worker process crashes or is retired
 * after a failure, sampled before cgroup removal and output-pump teardown.
 */
public data class PortalWorkerCrashReport(
    public val pid: Long,
    public val exitCode: Int?,
    public val signal: Int?,
    public val oomKilled: Boolean,
    public val memoryPeakBytes: Long?,
    public val lastOutputLines: List<String>,
    public val truncatedLines: Long,
    public val droppedLines: Long,
    public val reason: String,
) {
    init {
        require(pid > 0L) { "portal worker crash report pid must be positive" }
        require(truncatedLines >= 0L) { "portal worker crash report truncatedLines must be non-negative" }
        require(droppedLines >= 0L) { "portal worker crash report droppedLines must be non-negative" }
    }

    internal companion object {
        private const val POSIX_SIGNAL_EXIT_OFFSET = 128
        private const val POSIX_SIGNAL_EXIT_MIN = 129
        private const val POSIX_SIGNAL_EXIT_MAX = 255

        internal fun signalFromExitCode(exitCode: Int?): Int? =
            if (exitCode != null && exitCode in POSIX_SIGNAL_EXIT_MIN..POSIX_SIGNAL_EXIT_MAX) {
                exitCode - POSIX_SIGNAL_EXIT_OFFSET
            } else {
                null
            }
    }
}
