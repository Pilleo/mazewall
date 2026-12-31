@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ProcessCgroupLimits
import dev.mazewall.platform.cgroup.CgroupV2Controller
import dev.mazewall.platform.cgroup.CgroupV2UnavailableException
import dev.mazewall.platform.fd.ResourceRetirement
import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Optional delegated cgroup v2 scope owning one `MazewallProcess` child directory.
 *
 * Reuses `:platform`'s [CgroupV2Controller] for root/controller validation, control writes,
 * and `EBUSY`-retrying removal. Teardown writes `cgroup.kill = 1` when present before draining.
 */
internal class SubprocessCgroupScope internal constructor(
    internal val directory: Path,
    private val controller: CgroupV2Controller,
) {
    private val released = AtomicBoolean(false)

    fun attach(pid: Int) {
        require(pid > 0) { "child pid must be positive: $pid" }
        controller.writeControl(directory.resolve("cgroup.procs"), pid.toString())
    }

    fun killAndRelease() {
        if (!released.compareAndSet(false, true)) return
        val killFile = directory.resolve("cgroup.kill")
        try {
            if (Files.exists(killFile)) {
                controller.writeControl(killFile, "1")
            }
        } catch (_: NoSuchFileException) {
            // cgroup.kill unavailable on kernels < 5.14 or directory already removed.
        }
        controller.releaseDirectory(directory)
    }

    companion object {
        fun create(
            limits: ProcessCgroupLimits,
            spawnId: Long,
            controller: CgroupV2Controller = CgroupV2Controller(),
        ): SubprocessCgroupScope {
            val required =
                buildSet {
                    if (limits.pidsMax != null) add("pids")
                    if (limits.memoryMaxBytes != null) add("memory")
                }
            val _ = controller.validateDelegatedRoot(limits.delegatedRoot, required)
            val dirName = "mazewall-proc-$spawnId-${UUID.randomUUID()}"
            val childDir =
                try {
                    Files.createDirectory(limits.delegatedRoot.resolve(dirName))
                } catch (failure: IOException) {
                    throw CgroupV2UnavailableException(
                        "could not create child cgroup directory under ${limits.delegatedRoot}: ${failure.message ?: failure.javaClass.simpleName}",
                        failure,
                    )
                }
            val scope = SubprocessCgroupScope(childDir, controller)
            return ResourceRetirement.runWithRollback(
                action = {
                    limits.pidsMax?.let { maxPids ->
                        controller.writeControl(childDir.resolve("pids.max"), maxPids.toString())
                    }
                    limits.memoryMaxBytes?.let { maxBytes ->
                        controller.writeControl(childDir.resolve("memory.max"), maxBytes.toString())
                    }
                    scope
                },
                rollback = { scope.killAndRelease() },
            )
        }
    }
}
