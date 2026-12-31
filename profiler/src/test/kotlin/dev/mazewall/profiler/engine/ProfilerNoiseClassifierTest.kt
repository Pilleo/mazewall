package dev.mazewall.profiler.internal.engine
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.seccomp.SupervisedKind
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.nio.file.Path

class ProfilerNoiseClassifierTest {
    @Test
    fun `classification uses resolved evidence and path component boundaries without IO`() {
        val roots = listOf(Path.of("/jdk"))
        val noFilesystemAccess = object : Path by Path.of("/jdk/lib/modules") {
            override fun toRealPath(vararg options: java.nio.file.LinkOption): Path = error("Noise classification must not resolve filesystem paths")
        }
        assertTrue(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, noFilesystemAccess, roots, openFlags = 0L))
        assertTrue(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, Path.of("/jdk/missing"), roots, openFlags = 0L))
        assertFalse(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, Path.of("/jdk-evil/lib"), roots, openFlags = 0L))
        assertFalse(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, Path.of("/alias"), roots, openFlags = 0L))
        // Write/create/trunc/unknown opens under bypass paths must never be dropped as noise.
        for (flags in listOf(null, 1L, 2L, 0x40L, 0x200L)) {
            assertFalse(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, Path.of("/jdk/lib/modules"), roots, openFlags = flags))
        }
        for (kind in listOf(SupervisedKind.Connect, SupervisedKind.Accept, SupervisedKind.Exec, SupervisedKind.Spawn, SupervisedKind.Unknown)) {
            assertFalse(ProfilerNoiseClassifier.isNoise(kind, Path.of("/jdk/lib/modules"), roots, openFlags = 0L))
        }
    }

    @Test
    fun `read-only cgroup telemetry opens are noise while write and traversal opens are not`() {
        val noFilesystemAccess = object : Path by Path.of("/sys/fs/cgroup/user.slice/cpu.max") {
            override fun toRealPath(vararg options: java.nio.file.LinkOption): Path = error("Noise classification must not resolve filesystem paths")
        }
        assertTrue(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, noFilesystemAccess, emptyList(), openFlags = 0L))

        val telemetryPaths = listOf(
            "/sys/fs/cgroup/cpu.max",
            "/sys/fs/cgroup/user.slice/cpu.weight",
            "/sys/fs/cgroup/cpu.stat",
            "/sys/fs/cgroup/cpu.cfs_quota_us",
            "/sys/fs/cgroup/cpu.cfs_period_us",
            "/sys/fs/cgroup/cpu.shares",
            "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/memory.current",
            "/sys/fs/cgroup/memory.high",
            "/sys/fs/cgroup/memory.swap.max",
            "/sys/fs/cgroup/memory.limit_in_bytes",
            "/sys/fs/cgroup/memory.usage_in_bytes",
            "/sys/fs/cgroup/pids.max",
            "/sys/fs/cgroup/pids.current",
            "/sys/fs/cgroup/cgroup.controllers",
            "/sys/fs/cgroup/cgroup.procs",
            "/sys/fs/cgroup/cpuset.cpus",
            "/sys/fs/cgroup/cpuset.cpus.effective",
            "/sys/fs/cgroup/cpuset.mems",
            "/sys/fs/cgroup/cpuset.mems.effective",
        )
        for (p in telemetryPaths) {
            assertTrue(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, Path.of(p), emptyList(), openFlags = 0L), "Expected noise for $p")
        }

        // Write/create/trunc/append/null flags must never be classified as noise.
        for (flags in listOf(null, 1L, 2L, 0x40L, 0x200L, 0x400L)) {
            assertFalse(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, Path.of("/sys/fs/cgroup/cpu.max"), emptyList(), openFlags = flags))
        }

        // Traversal, sibling prefix, relative, and non-telemetry files must not be noise.
        for (p in listOf(
            "/sys/fs/cgroup/../etc/cpu.max",
            "/sys/fs/cgroup/user.slice/../cpu.max",
            "/sys/fs/cgroup-evil/cpu.max",
            "/sys/fs/cgroup/cgroup.subtree_control",
            "sys/fs/cgroup/cpu.max",
        )) {
            assertFalse(ProfilerNoiseClassifier.isNoise(SupervisedKind.Open, Path.of(p), emptyList(), openFlags = 0L), "Expected non-noise for $p")
        }
    }
}
