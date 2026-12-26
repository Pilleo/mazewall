package io.mazewall.portal.internal
import io.mazewall.portal.PortalBlockIoLimit
import io.mazewall.portal.PortalCgroupUnavailableException
import io.mazewall.portal.PortalCgroupUsage
import io.mazewall.portal.PortalWorkerProfile
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/** Local ownership boundary for one worker cgroup. */
internal data class PortalCgroupHandle(
    val directory: Path,
)

/** cgroup v2 filesystem adapter; its effects are confined to the configured delegated root. */
internal interface PortalCgroupController {
    fun createAndAttach(
        root: Path,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle?

    /** Isolated workers always receive an owned child group, even without optional limits. */
    fun createAndAttachOwned(
        root: Path,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle

    fun verifyTaskCount(
        handle: PortalCgroupHandle,
        maxTasks: Int,
    )

    fun release(handle: PortalCgroupHandle)

    fun sample(handle: PortalCgroupHandle): PortalCgroupUsage

    fun sampleMemoryPeakBytes(handle: PortalCgroupHandle): Long? = null
}

/** Required launch setup rejects filesystem imitations before returning a cgroup owner. */
internal fun PortalCgroupController.attachRequired(
    root: Path?,
    pid: Long,
    profile: PortalWorkerProfile,
): PortalCgroupHandle? =
    root?.let {
    if (profile.requiresCgroup && Files.getFileStore(it).type() != "cgroup2") {
        throw PortalCgroupUnavailableException("delegated root is not a cgroup v2 filesystem")
    }
    createAndAttach(it, pid, profile)
}

internal class LocalPortalCgroupController(
    private val createGroupDirectory: (Path) -> Path = Files::createDirectory,
    private val readProcs: (Path) -> String? = ::readCgroupProcs,
    private val sleepMillis: (Long) -> Unit = Thread::sleep,
) : PortalCgroupController {
    private val sequence = AtomicLong()

    override fun createAndAttach(
        root: Path,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle? {
        if (!profile.requiresCgroup) return null
        return createAndAttachOwned(root, pid, profile)
    }

    override fun createAndAttachOwned(
        root: Path,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle {
        validateRoot(root, profile)
        val directory = root.resolve("portal-$pid-${sequence.incrementAndGet()}")
        return createConfiguredDirectory(directory) {
            profile.memoryMaxBytes?.let { write(directory.resolve("memory.max"), it.toString()) }
            profile.cpuLimit?.let { write(directory.resolve("cpu.max"), it.cpuMaxValue()) }
            profile.maxTasks?.let { write(directory.resolve("pids.max"), it.toString()) }
            applyBlockIo(directory, profile.resources.blockIo)
            write(directory.resolve("cgroup.procs"), pid.toString())
        }
    }

    internal fun createConfiguredDirectory(
        directory: Path,
        configure: () -> Unit,
    ): PortalCgroupHandle {
        val owned = try {
            createGroupDirectory(directory)
        } catch (failure: IOException) {
            throw setupFailure(failure)
        }
        return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = {
                try {
                    configure()
                } catch (failure: IOException) {
                    throw setupFailure(failure)
                }
                PortalCgroupHandle(owned)
            },
            rollback = { Files.deleteIfExists(owned) },
        )
    }

    private fun setupFailure(failure: IOException): PortalCgroupUnavailableException =
        PortalCgroupUnavailableException("could not create or attach worker cgroup: ${failure.message ?: failure.javaClass.simpleName}").also { it.addSuppressed(failure) }

    private fun applyBlockIo(
        directory: Path,
        limits: List<PortalBlockIoLimit>,
    ) {
        if (limits.isEmpty()) return
        val control = directory.resolve("io.max")
        limits.forEach { write(control, it.ioMaxCommand()) }
        val actual = Files.readAllLines(control, StandardCharsets.UTF_8)
        limits.forEach { limit ->
            if (!limit.isApplied(actual)) {
                throw IOException("could not verify io.max rates for block device ${limit.device}")
            }
        }
    }

    override fun verifyTaskCount(
        handle: PortalCgroupHandle,
        maxTasks: Int,
    ) {
        val rawCount = try {
            Files.readString(handle.directory.resolve("pids.current"), StandardCharsets.UTF_8).trim()
        } catch (failure: IOException) {
            val unavailable = PortalCgroupUnavailableException("could not read worker pids.current: ${failure.message ?: failure.javaClass.simpleName}")
            unavailable.addSuppressed(failure)
            throw unavailable
        }
        val current = rawCount.toIntOrNull()?.takeIf { it > 0 }
            ?: unavailable("worker pids.current is not a positive task count")
        if (current > maxTasks) {
            unavailable("worker pids.current=$current exceeds pids.max=$maxTasks after attachment")
        }
    }

    override fun release(handle: PortalCgroupHandle) {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(RELEASE_TIMEOUT_MS)
        val procs = handle.directory.resolve("cgroup.procs")
        while (true) {
            val activeProcs = try {
                readProcs(procs)?.trim()
            } catch (failure: IOException) {
                val unavailable = PortalCgroupUnavailableException(
                    "could not read worker cgroup ${handle.directory.fileName}/cgroup.procs: ${failure.message ?: failure.javaClass.simpleName}",
                )
                unavailable.addSuppressed(failure)
                throw unavailable
            }
            if (activeProcs.isNullOrEmpty()) break
            sleepBeforeRetry(handle, deadlineNanos, "still has active processes after $RELEASE_TIMEOUT_MS ms")
        }
        while (true) {
            try {
                Files.deleteIfExists(handle.directory)
                return
            } catch (failure: IOException) {
                if (isEbusy(failure) && deadlineNanos - System.nanoTime() > 0L) {
                    sleepBeforeRetry(handle, deadlineNanos, "remained busy after $RELEASE_TIMEOUT_MS ms", failure)
                    continue
                }
                val unavailable = PortalCgroupUnavailableException(
                    "could not remove worker cgroup ${handle.directory.fileName}: ${failure.message ?: failure.javaClass.simpleName}",
                )
                unavailable.addSuppressed(failure)
                throw unavailable
            }
        }
    }

    private fun sleepBeforeRetry(
        handle: PortalCgroupHandle,
        deadlineNanos: Long,
        timeoutDetail: String,
        cause: IOException? = null,
    ) {
        val remainingNanos = deadlineNanos - System.nanoTime()
        if (remainingNanos <= 0L) {
            val unavailable = PortalCgroupUnavailableException("worker cgroup ${handle.directory.fileName} $timeoutDetail")
            if (cause != null) unavailable.addSuppressed(cause)
            throw unavailable
        }
        val delayMs = TimeUnit.NANOSECONDS.toMillis(remainingNanos).coerceIn(1L, RELEASE_POLL_INTERVAL_MS)
        try {
            sleepMillis(delayMs)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            val unavailable = PortalCgroupUnavailableException("interrupted while waiting for worker cgroup ${handle.directory.fileName} to drain")
            unavailable.addSuppressed(interrupted)
            if (cause != null) unavailable.addSuppressed(cause)
            throw unavailable
        }
    }

    override fun sample(handle: PortalCgroupHandle): PortalCgroupUsage {
        fun value(name: String): String? =
            try {
                Files.readString(handle.directory.resolve(name), StandardCharsets.UTF_8).trim()
            } catch (_: IOException) {
                null
            }
        val memoryEvents =
            value("memory.events")
                ?.lineSequence()
                ?.mapNotNull { line -> line.split(Regex("\\s+"), limit = 2).takeIf { it.size == 2 } }
                ?.associate { (key, raw) -> key to raw.toLongOrNull() }
                .orEmpty()
        val cpuUsageMicros =
            value("cpu.stat")
                ?.lineSequence()
                ?.map { it.split(Regex("\\s+"), limit = 2) }
                ?.firstOrNull { it.size == 2 && it[0] == "usage_usec" }
                ?.get(1)
                ?.toLongOrNull()
        return PortalCgroupUsage(
            directory = handle.directory.toString(),
            memoryCurrentBytes = value("memory.current")?.toLongOrNull(),
            memoryEvents = memoryEvents,
            cpuUsageMicros = cpuUsageMicros,
        )
    }

    override fun sampleMemoryPeakBytes(handle: PortalCgroupHandle): Long? =
        try {
            Files.readString(handle.directory.resolve("memory.peak"), StandardCharsets.UTF_8).trim().toLongOrNull()
        } catch (_: IOException) {
            null
        }

    private fun validateRoot(
        root: Path,
        profile: PortalWorkerProfile,
    ) {
        if (Files.isSymbolicLink(root) || !Files.isDirectory(root, NOFOLLOW_LINKS)) {
            unavailable("delegated root must be a real directory")
        }
        val enabledControllers =
            try {
                Files
                    .readString(root.resolve("cgroup.subtree_control"), StandardCharsets.UTF_8)
                    .trim()
                    .split(Regex("\\s+"))
            } catch (_: IOException) {
                unavailable("delegated root has no readable cgroup.subtree_control")
            }.toSet()
        if (profile.memoryMaxBytes != null && "memory" !in enabledControllers) {
            unavailable("delegated root does not enable the memory controller for child groups")
        }
        if (profile.cpuLimit != null && "cpu" !in enabledControllers) {
            unavailable("delegated root does not enable the cpu controller for child groups")
        }
        if (profile.maxTasks != null && "pids" !in enabledControllers) {
            unavailable("delegated root does not enable the pids controller for child groups")
        }
        if (profile.resources.blockIo.isNotEmpty() && "io" !in enabledControllers) {
            unavailable("delegated root does not enable the io controller for child groups")
        }
    }

    private fun unavailable(reason: String): Nothing = throw PortalCgroupUnavailableException(reason)

    private fun write(
        path: Path,
        value: String,
    ) {
        Files.writeString(path, "$value\n", StandardCharsets.UTF_8, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
    }

    private companion object {
        const val RELEASE_POLL_INTERVAL_MS = 20L
        const val RELEASE_TIMEOUT_MS = 2_000L
    }
}

private fun readCgroupProcs(path: Path): String? =
    try {
        Files.readString(path, StandardCharsets.UTF_8)
    } catch (_: NoSuchFileException) {
        null
    }

private fun isEbusy(failure: IOException): Boolean = failure is FileSystemException && failure.reason?.contains("Device or resource busy", ignoreCase = true) == true

internal object RealPortalCgroupController : PortalCgroupController {
    private val delegate = LocalPortalCgroupController()

    override fun createAndAttach(
        root: Path,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle? = delegate.createAndAttach(root, pid, profile)

    override fun createAndAttachOwned(
        root: Path,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle = delegate.createAndAttachOwned(root, pid, profile)

    override fun verifyTaskCount(
        handle: PortalCgroupHandle,
        maxTasks: Int,
    ) = delegate.verifyTaskCount(handle, maxTasks)

    override fun release(handle: PortalCgroupHandle) = delegate.release(handle)

    override fun sample(handle: PortalCgroupHandle): PortalCgroupUsage = delegate.sample(handle)

    override fun sampleMemoryPeakBytes(handle: PortalCgroupHandle): Long? = delegate.sampleMemoryPeakBytes(handle)

    internal fun createConfiguredDirectory(
        directory: Path,
        configure: () -> Unit,
    ): PortalCgroupHandle = delegate.createConfiguredDirectory(directory, configure)
}
