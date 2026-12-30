package io.mazewall.profiler.internal.engine

import io.mazewall.platform.lifecycle.isUnder
import io.mazewall.platform.seccomp.SupervisedKind
import io.mazewall.profiler.compiler.LinuxOpenFlags
import java.nio.file.Path

/** Pure classification of already-resolved path evidence; never publishes or replies. */
internal object ProfilerNoiseClassifier {
    private val CGROUP_ROOT: Path = Path.of("/sys/fs/cgroup")

    private val CGROUP_TELEMETRY_FILES: Set<String> = setOf(
        "cpu.max",
        "cpu.weight",
        "cpu.stat",
        "cpu.cfs_quota_us",
        "cpu.cfs_period_us",
        "cpu.shares",
        "memory.max",
        "memory.current",
        "memory.high",
        "memory.swap.max",
        "memory.limit_in_bytes",
        "memory.usage_in_bytes",
        "pids.max",
        "pids.current",
        "cgroup.controllers",
        "cgroup.procs",
        "cpuset.cpus",
        "cpuset.cpus.effective",
        "cpuset.mems",
        "cpuset.mems.effective",
    )

    fun isNoise(
        kind: SupervisedKind,
        original: Path,
        bypassPaths: List<Path>,
        openFlags: Long?,
    ): Boolean {
        if (kind !is SupervisedKind.Open) return false
        if (openFlags == null || LinuxOpenFlags.isWrite(openFlags)) return false
        // Evidence is already normalized by the resolver. Do not touch arbitrary tracee
        // filesystem paths on the reactor just to suppress observation noise.
        return bypassPaths.any { isUnder(original, it) } || isReadOnlyCgroupTelemetry(original)
    }

    private fun isReadOnlyCgroupTelemetry(path: Path): Boolean {
        if (!path.isAbsolute) return false
        for (i in 0 until path.nameCount) {
            if (path.getName(i).toString() == "..") return false
        }
        if (!isUnder(path, CGROUP_ROOT)) return false
        val fileName = path.fileName?.toString() ?: return false
        return fileName in CGROUP_TELEMETRY_FILES
    }
}
