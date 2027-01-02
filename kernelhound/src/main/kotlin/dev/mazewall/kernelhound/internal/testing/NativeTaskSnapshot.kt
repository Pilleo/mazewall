@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.platform.process.ProcStatParser
import dev.mazewall.platform.process.ProcStatResult
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class NativeTaskKey(
    val tid: Int,
    val startTimeTicks: Long,
)

internal data class NativeTaskEntry(
    val key: NativeTaskKey,
    val comm: String,
)

/**
 * Snapshots Linux `/proc/self/task` OS threads keyed by `(tid, starttime)` to detect unattached
 * native thread leaks that are invisible to `Thread.getAllStackTraces()`.
 *
 * Reuses [ProcStatParser] for `/proc/self/task/<tid>/stat` parsing and runs strictly outside
 * active `IoBoundary`/`SyscallFault` tracking under [InternalSnapshotGuard].
 */
internal object NativeTaskSnapshot {
    internal const val LINUX_COMM_MAX_BYTES = 15
    private const val UTF8_CONTINUATION_MASK = 0xC0
    private const val UTF8_CONTINUATION_PREFIX = 0x80
    private const val SYNTHETIC_SYSCALL_NUMBER = -1
    private const val UNATTACHED_LOGICAL_THREAD_ID = -1L
    private const val GC_THREAD_COMM_PREFIX = "GC Thread#"
    private val DEFAULT_PROC_TASK_DIR: Path = Path.of("/proc/self/task")

    /**
     * Exact 15-byte Linux `TASK_COMM_LEN - 1` allowlist for built-in Mazewall and JDK worker
     * threads verified against `origin/master`. `GC Thread#` is prefix-matched (10 bytes).
     */
    internal val JVM_WORKER_COMM_ALLOWLIST: Set<String> =
        setOf(
            // Mazewall internal threads
            "mazewall-conten",
            "mazewall-barrie",
            "mazewall-test-i",
            "mazewall-test-t",
            "mazewall-test-s",
            "supervisor-sock",
            "seccomp-install",
            // JDK internal threads
            "G1 Main Marker",
            "C1 CompilerThre",
            "C2 CompilerThre",
            "Signal Dispatch",
            "Reference Handl",
            "Finalizer",
            "Common-Cleaner",
            "Notification Th",
            "Monitor Deflati",
            "VM Periodic Tas",
            "VM Thread",
            "VirtualThread-u",
            "Attach Listener",
            "JFR Recorder Th",
        )

    private const val FEATURE_MESSAGE =
        "IoBoundarySpec.forbidNativeThreadLeaks requires readable Linux /proc/self/task"

    internal fun capture(
        policy: OnUnsupportedPlatform,
        procTaskDir: Path = DEFAULT_PROC_TASK_DIR,
        isLinux: Boolean = isLinuxOs(),
    ): Map<NativeTaskKey, NativeTaskEntry>? {
        if (!isLinux) {
            val _ =
                TestProfilerRuntime.evaluateFeatureGate(
                    policy = policy,
                    isLinux = false,
                    supported = false,
                    featureMessage = FEATURE_MESSAGE,
                )
            return null
        }
        return try {
            readSnapshot(procTaskDir)
        } catch (ex: IOException) {
            handleUnreadableProc(policy, ex)
        } catch (ex: SecurityException) {
            handleUnreadableProc(policy, ex)
        }
    }

    internal fun readSnapshot(procTaskDir: Path = DEFAULT_PROC_TASK_DIR): Map<NativeTaskKey, NativeTaskEntry> =
        InternalSnapshotGuard.guarded {
            val result = LinkedHashMap<NativeTaskKey, NativeTaskEntry>()
            Files.list(procTaskDir).use { stream ->
                val iterator = stream.iterator()
                while (iterator.hasNext()) {
                    val entryPath = iterator.next()
                    val tid = entryPath.fileName?.toString()?.toIntOrNull() ?: continue
                    val parsed = readTaskEntry(entryPath, tid) ?: continue
                    result[parsed.key] = parsed
                }
            }
            result
        }

    internal fun readTaskEntry(
        taskDir: Path,
        tid: Int,
    ): NativeTaskEntry? {
        val statRaw = readFileIgnoringEnoent(taskDir.resolve("stat"))
        val startTimeTicks =
            when (val parsed = ProcStatParser.parse(statRaw)) {
                is ProcStatResult.Parsed -> parsed.startTimeTicks
                ProcStatResult.Unavailable,
                ProcStatResult.Malformed,
                -> null
            }
        val commRaw = if (startTimeTicks != null) readFileIgnoringEnoent(taskDir.resolve("comm")) else null
        return if (startTimeTicks != null && commRaw != null) {
            NativeTaskEntry(
                key = NativeTaskKey(tid = tid, startTimeTicks = startTimeTicks),
                comm = commRaw.trimEnd('\r', '\n'),
            )
        } else {
            null
        }
    }

    internal fun isAllowlistedComm(comm: String): Boolean = comm.startsWith(GC_THREAD_COMM_PREFIX) || comm in JVM_WORKER_COMM_ALLOWLIST

    internal fun findLeakedTasks(
        before: Map<NativeTaskKey, NativeTaskEntry>,
        after: Map<NativeTaskKey, NativeTaskEntry>,
    ): List<NativeTaskEntry> =
        after.entries
            .asSequence()
            .filter { (key, entry) -> key !in before && !isAllowlistedComm(entry.comm) }
            .map { it.value }
            .sortedWith(compareBy<NativeTaskEntry> { it.comm }.thenBy { it.key.tid }.thenBy { it.key.startTimeTicks })
            .toList()

    internal fun findLeakedTasksOrEmpty(
        enabled: Boolean,
        before: Map<NativeTaskKey, NativeTaskEntry>?,
        after: Map<NativeTaskKey, NativeTaskEntry>?,
    ): List<NativeTaskEntry> = if (enabled && before != null && after != null) findLeakedTasks(before, after) else emptyList()

    internal fun buildLeakViolations(
        enabled: Boolean,
        leakedNative: List<NativeTaskEntry>,
        leakedPlatformThreads: List<LeakedThreadInfo>,
        scopeName: String,
    ): List<KernelViolation> {
        if (!enabled) return emptyList()
        return deduplicateAgainstPlatformThreads(leakedNative, leakedPlatformThreads)
            .map { buildLeakViolation(it, scopeName) }
    }

    internal fun deduplicateAgainstPlatformThreads(
        leakedNative: List<NativeTaskEntry>,
        leakedPlatformThreads: List<LeakedThreadInfo>,
        knownLeakedPlatformTids: Set<Int> = emptySet(),
    ): List<NativeTaskEntry> {
        if (leakedNative.isEmpty()) return emptyList()
        if (leakedPlatformThreads.isEmpty() && knownLeakedPlatformTids.isEmpty()) return leakedNative
        val remainingComms = HashMap<String, Int>()
        for (platformThread in leakedPlatformThreads) {
            val truncated = truncateLinuxComm(platformThread.name)
            remainingComms[truncated] = (remainingComms[truncated] ?: 0) + 1
        }
        val out = ArrayList<NativeTaskEntry>(leakedNative.size)
        for (entry in leakedNative) {
            val isKnownTid = entry.key.tid in knownLeakedPlatformTids
            val count = remainingComms[entry.comm] ?: 0
            when {
                isKnownTid -> {
                    if (count > 0) remainingComms[entry.comm] = count - 1
                }
                count > 0 -> remainingComms[entry.comm] = count - 1
                else -> out.add(entry)
            }
        }
        return out
    }

    internal fun truncateLinuxComm(name: String): String {
        val bytes = name.toByteArray(StandardCharsets.UTF_8)
        if (bytes.size <= LINUX_COMM_MAX_BYTES) return name
        var end = LINUX_COMM_MAX_BYTES
        // Back up past any UTF-8 continuation bytes (10xxxxxx) so we never split a code point.
        while (end > 0 && (bytes[end].toInt() and UTF8_CONTINUATION_MASK) == UTF8_CONTINUATION_PREFIX) {
            end--
        }
        return String(bytes, 0, end, StandardCharsets.UTF_8)
    }

    internal fun buildLeakViolation(
        entry: NativeTaskEntry,
        scopeName: String,
    ): KernelViolation =
        KernelViolation(
            rule = ViolationRule.NATIVE_THREAD_LEAK_DETECTED,
            syscallName = "scope-close",
            syscallNumber = SYNTHETIC_SYSCALL_NUMBER,
            thread =
                ViolationThread(
                    tid = entry.key.tid,
                    logicalThreadId = UNATTACHED_LOGICAL_THREAD_ID,
                    threadName = entry.comm,
                    isVirtualThread = false,
                ),
            timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
            fdMetadata = null,
            detail =
                "Native OS thread '${entry.comm}' (tid=${entry.key.tid}, starttime=${entry.key.startTimeTicks}, " +
                    "process-global) remained alive after scope '$scopeName' closed",
            stackTrace = emptyList(),
            processGlobal = true,
        )

    private fun readFileIgnoringEnoent(path: Path): String? =
        try {
            Files.readString(path, StandardCharsets.UTF_8)
        } catch (_: NoSuchFileException) {
            null
        }

    private fun handleUnreadableProc(
        policy: OnUnsupportedPlatform,
        cause: Exception,
    ): Map<NativeTaskKey, NativeTaskEntry>? {
        val reason = cause.message ?: cause.javaClass.simpleName
        val _ =
            TestProfilerRuntime.evaluateFeatureGate(
                policy = policy,
                isLinux = true,
                supported = false,
                featureMessage = "$FEATURE_MESSAGE ($reason)",
            )
        return null
    }

    private fun isLinuxOs(): Boolean = System.getProperty("os.name").orEmpty().contains("Linux", ignoreCase = true)
}
