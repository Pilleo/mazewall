package dev.mazewall.platform.cgroup

import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.concurrent.TimeUnit

/** Thrown when a delegated cgroup v2 hierarchy is missing, invalid, or cannot be cleaned up. */
@MazewallInternal
public class CgroupV2UnavailableException(
    message: String,
    cause: Throwable? = null,
) : MazewallException(message, cause)

/**
 * Shared hardened cgroup v2 operations (controller verification via `cgroup.subtree_control`,
 * real-directory checks, and `EBUSY`-retrying removal) reusable by `:enforcer` and `:portals`.
 */
@MazewallInternal
public class CgroupV2Controller(
    private val readProcs: (Path) -> String? = ::defaultReadProcs,
    private val deleteDirectory: (Path) -> Boolean = Files::deleteIfExists,
    private val sleepMillis: (Long) -> Unit = Thread::sleep,
    private val nanoClock: () -> Long = System::nanoTime,
    private val releaseTimeoutMs: Long = DEFAULT_RELEASE_TIMEOUT_MS,
    private val releasePollIntervalMs: Long = DEFAULT_RELEASE_POLL_INTERVAL_MS,
) {
    init {
        require(releaseTimeoutMs >= 0L) { "releaseTimeoutMs must be non-negative: $releaseTimeoutMs" }
        require(releasePollIntervalMs > 0L) { "releasePollIntervalMs must be positive: $releasePollIntervalMs" }
    }

    /**
     * Validates that [root] is a non-symlink directory with a readable `cgroup.subtree_control`
     * enabling every controller in [requiredControllers].
     */
    public fun validateDelegatedRoot(
        root: Path,
        requiredControllers: Set<String> = emptySet(),
    ): Set<String> {
        if (Files.isSymbolicLink(root) || !Files.isDirectory(root, NOFOLLOW_LINKS)) {
            unavailable("delegated cgroup root must be a real directory: $root")
        }
        val raw =
            try {
                Files.readString(root.resolve("cgroup.subtree_control"), StandardCharsets.UTF_8).trim()
            } catch (failure: IOException) {
                unavailable("delegated cgroup root has no readable cgroup.subtree_control: $root", failure)
            }
        val enabled = if (raw.isEmpty()) emptySet() else raw.split(WHITESPACE).toSet()
        for (controller in requiredControllers) {
            if (controller !in enabled) {
                unavailable("delegated cgroup root does not enable required controller '$controller': $root")
            }
        }
        return enabled
    }

    private fun unavailable(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw CgroupV2UnavailableException(message, cause)

    /** Writes a single control value (newline-terminated UTF-8) to [controlFile]. */
    public fun writeControl(
        controlFile: Path,
        value: String,
    ) {
        Files.writeString(
            controlFile,
            "$value\n",
            StandardCharsets.UTF_8,
            StandardOpenOption.WRITE,
            StandardOpenOption.TRUNCATE_EXISTING,
        )
    }

    /**
     * Waits until `cgroup.procs` is empty and removes [directory], retrying transient
     * `EBUSY` failures until [releaseTimeoutMs] elapses.
     */
    public fun releaseDirectory(directory: Path) {
        val deadlineNanos = nanoClock() + TimeUnit.MILLISECONDS.toNanos(releaseTimeoutMs)
        val procsFile = directory.resolve("cgroup.procs")
        while (true) {
            val activeProcs =
                try {
                    readProcs(procsFile)?.trim()
                } catch (failure: IOException) {
                    throw CgroupV2UnavailableException(
                        "could not read cgroup ${directory.fileName}/cgroup.procs: ${failure.message ?: failure.javaClass.simpleName}",
                        failure,
                    )
                }
            if (activeProcs.isNullOrEmpty()) break
            sleepBeforeRetry(directory, deadlineNanos, "still has active processes after $releaseTimeoutMs ms", null)
        }
        while (true) {
            try {
                val _ = deleteDirectory(directory)
                return
            } catch (failure: IOException) {
                if (isEbusy(failure) && deadlineNanos - nanoClock() > 0L) {
                    sleepBeforeRetry(directory, deadlineNanos, "remained busy after $releaseTimeoutMs ms", failure)
                    continue
                }
                throw CgroupV2UnavailableException(
                    "could not remove cgroup ${directory.fileName}: ${failure.message ?: failure.javaClass.simpleName}",
                    failure,
                )
            }
        }
    }

    private fun sleepBeforeRetry(
        directory: Path,
        deadlineNanos: Long,
        timeoutDetail: String,
        cause: IOException?,
    ) {
        val remainingNanos = deadlineNanos - nanoClock()
        if (remainingNanos <= 0L) {
            throw CgroupV2UnavailableException("cgroup ${directory.fileName} $timeoutDetail", cause)
        }
        val delayMs = TimeUnit.NANOSECONDS.toMillis(remainingNanos).coerceIn(1L, releasePollIntervalMs)
        try {
            sleepMillis(delayMs)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            val error = CgroupV2UnavailableException("interrupted while waiting for cgroup ${directory.fileName} to drain", interrupted)
            if (cause != null) error.addSuppressed(cause)
            throw error
        }
    }

    @MazewallInternal
    public companion object {
        public const val DEFAULT_RELEASE_POLL_INTERVAL_MS: Long = 20L
        public const val DEFAULT_RELEASE_TIMEOUT_MS: Long = 2_000L
        private val WHITESPACE = Regex("\\s+")

        public fun isEbusy(failure: IOException): Boolean =
            failure is FileSystemException &&
                failure.reason?.contains("Device or resource busy", ignoreCase = true) == true

        private fun defaultReadProcs(path: Path): String? =
            try {
                Files.readString(path, StandardCharsets.UTF_8)
            } catch (_: NoSuchFileException) {
                null
            }
    }
}
