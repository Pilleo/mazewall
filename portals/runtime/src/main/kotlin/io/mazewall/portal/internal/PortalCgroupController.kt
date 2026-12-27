package io.mazewall.portal.internal
import io.mazewall.platform.cgroup.CgroupV2Controller
import io.mazewall.platform.cgroup.CgroupV2UnavailableException
import io.mazewall.portal.PortalBlockIoLimit
import io.mazewall.portal.PortalCgroupUnavailableException
import io.mazewall.portal.PortalCgroupUsage
import io.mazewall.portal.PortalWorkerProfile
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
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
    readProcs: (Path) -> String? = ::readCgroupProcs,
    sleepMillis: (Long) -> Unit = Thread::sleep,
) : PortalCgroupController {
    private val sequence = AtomicLong()
    private val sharedController =
        CgroupV2Controller(
            readProcs = readProcs,
            sleepMillis = sleepMillis,
            releaseTimeoutMs = RELEASE_TIMEOUT_MS,
            releasePollIntervalMs = RELEASE_POLL_INTERVAL_MS,
        )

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
        try {
            sharedController.releaseDirectory(handle.directory)
        } catch (failure: CgroupV2UnavailableException) {
            val unavailable = PortalCgroupUnavailableException(failure.message ?: "could not release worker cgroup")
            failure.cause?.let(unavailable::addSuppressed)
            unavailable.suppressed.forEach { _ -> }
            failure.suppressed.forEach(unavailable::addSuppressed)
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
        val required =
            buildSet {
                if (profile.memoryMaxBytes != null) add("memory")
                if (profile.cpuLimit != null) add("cpu")
                if (profile.maxTasks != null) add("pids")
                if (profile.resources.blockIo.isNotEmpty()) add("io")
            }
        try {
            val _ = sharedController.validateDelegatedRoot(root, required)
        } catch (failure: CgroupV2UnavailableException) {
            unavailable(failure.message ?: "delegated cgroup root unavailable")
        }
    }

    private fun unavailable(reason: String): Nothing = throw PortalCgroupUnavailableException(reason)

    private fun write(
        path: Path,
        value: String,
    ) {
        sharedController.writeControl(path, value)
    }

    private companion object {
        const val RELEASE_POLL_INTERVAL_MS = 20L
        const val RELEASE_TIMEOUT_MS = 2_000L
    }
}

private fun readCgroupProcs(path: Path): String? =
    try {
        Files.readString(path, StandardCharsets.UTF_8)
    } catch (_: java.nio.file.NoSuchFileException) {
        null
    }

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
