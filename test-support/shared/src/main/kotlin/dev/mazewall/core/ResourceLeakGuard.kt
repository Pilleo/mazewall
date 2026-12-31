package dev.mazewall.core

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessPipeCleaner
import org.junit.jupiter.api.extension.AfterEachCallback
import org.junit.jupiter.api.extension.BeforeEachCallback
import org.junit.jupiter.api.extension.ExtendWith
import org.junit.jupiter.api.extension.ExtensionContext
import org.junit.jupiter.api.extension.ExtensionContext.Namespace
import org.junit.platform.launcher.LauncherSession
import org.junit.platform.launcher.LauncherSessionListener
import java.io.File
import java.lang.annotation.Inherited

/** Fails a test if any newly created [NativeArena] or owned [FdEpoch] entry remains live after teardown. */
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
@Inherited
@ExtendWith(ResourceLeakGuard::class)
public annotation class GuardResourceLeaks

/** Fails a `@NeedsFreshJvm` test if any new OS file descriptor inode remains open after teardown. */
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
@Inherited
@ExtendWith(FreshJvmFdLeakGuard::class)
public annotation class GuardFreshJvmFdLeaks

@OptIn(MazewallInternal::class)
public object ResourceLeakAssertions {
    public fun <T> assertNoResourceLeaks(block: () -> T): T {
        val beforeArenas = NativeArena.snapshotLive().map { it.id }.toSet()
        val beforeFds = FdEpoch.snapshotOwned().map { it.generation }.toSet()
        val result = block()
        val leakedArenas = NativeArena.snapshotLive().filter { it.id !in beforeArenas }
        val leakedFds = FdEpoch.snapshotOwned().filter { it.generation !in beforeFds }
        if (leakedArenas.isNotEmpty() || leakedFds.isNotEmpty()) {
            throw AssertionError(formatLeakReport("assertNoResourceLeaks", leakedArenas, leakedFds))
        }
        return result
    }

    public fun <T> assertNoOsFdLeaks(block: () -> T): T {
        val before = snapshotOpenFdInodes()
        val result = block()
        val after = snapshotOpenFdInodes()
        val leaked = after - before
        if (leaked.isNotEmpty()) {
            throw AssertionError("OS file descriptor leak detected: ${leaked.size} new open inode(s): $leaked")
        }
        return result
    }

    /** Returns `(st_dev, st_ino)` pairs for every live descriptor in `/proc/self/fd`. */
    public fun snapshotOpenFdInodes(): Set<Pair<Long, Long>> {
        val entries = File("/proc/self/fd").list() ?: return emptySet()
        val native = LinuxNative.snapshot()
        val inodes = HashSet<Pair<Long, Long>>()
        NativeArena.ofConfined().use { arena ->
            val statBuf = arena.allocate(Layouts.STAT_SIZE, 8L)
            for (name in entries) {
                val fd = name.toIntOrNull() ?: continue
                if (native.fileSystem.fstat(FileDescriptor.generic(fd), statBuf) is LinuxNative.SyscallResult.Success) {
                    val dev = statBuf.readLong(Layouts.STAT_DEV_OFFSET)
                    val ino = statBuf.readLong(Layouts.STAT_INO_OFFSET)
                    inodes += dev to ino
                }
            }
        }
        return inodes
    }

    internal fun formatLeakReport(
        label: String,
        leakedArenas: List<NativeArena.LiveArena>,
        leakedFds: List<FdEpoch.LiveOwnedDescriptor>,
    ): String {
        val out = StringBuilder("$label detected unclosed native resources:")
        for (arena in leakedArenas) {
            out.append("\n  - NativeArena(id=${arena.id}, isShared=${arena.isShared})")
            arena.allocationSite?.let { site ->
                out.append(" allocated at:\n").append(
                    site
                    .stackTraceToString()
                    .lineSequence()
                    .take(16)
                    .joinToString("\n") { "      $it" },
                )
            }
        }
        for (fd in leakedFds.take(25)) {
            out.append("\n  - OwnedFileDescriptor(fd=${fd.fd}, generation=${fd.generation})")
            fd.allocationSite?.let { site ->
                out.append(" adopted at:\n").append(
                    site
                    .stackTraceToString()
                    .lineSequence()
                    .take(16)
                    .joinToString("\n") { "      $it" },
                )
            }
        }
        if (leakedFds.size > 25) {
            out.append("\n  ... and ${leakedFds.size - 25} more")
        }
        return out.toString()
    }
}

@OptIn(MazewallInternal::class)
public class ResourceLeakGuard :
    BeforeEachCallback,
    AfterEachCallback {
    private data class Baseline(
        val arenaIds: Set<Long>,
        val fdGenerations: Set<Long>,
    )

    override fun beforeEach(context: ExtensionContext) {
        context.getStore(NAMESPACE).put(
            BASELINE_KEY,
            Baseline(
                arenaIds = NativeArena.snapshotLive().map { it.id }.toSet(),
                fdGenerations = FdEpoch.snapshotOwned().map { it.generation }.toSet(),
            ),
        )
    }

    override fun afterEach(context: ExtensionContext) {
        val baseline = context.getStore(NAMESPACE).remove(BASELINE_KEY, Baseline::class.java) ?: return
        val leakedArenas = NativeArena.snapshotLive().filter { it.id !in baseline.arenaIds }
        val leakedFds = FdEpoch.snapshotOwned().filter { it.generation !in baseline.fdGenerations }
        if (leakedArenas.isNotEmpty() || leakedFds.isNotEmpty()) {
            throw AssertionError(ResourceLeakAssertions.formatLeakReport("ResourceLeakGuard (${context.displayName})", leakedArenas, leakedFds))
        }
    }

    private companion object {
        val NAMESPACE: Namespace = Namespace.create(ResourceLeakGuard::class.java)
        const val BASELINE_KEY = "baseline"
    }
}

public class FreshJvmFdLeakGuard :
    BeforeEachCallback,
    AfterEachCallback {
    override fun beforeEach(context: ExtensionContext) {
        context.getStore(NAMESPACE).put(INODES_KEY, ResourceLeakAssertions.snapshotOpenFdInodes())
    }

    // SUPPRESSION-RATIONALE: [junit-store] JUnit ExtensionContext.Store erases value type to Any; exact Set<Pair<Long, Long>> is stored by beforeEach.
    @Suppress("UNCHECKED_CAST")
    override fun afterEach(context: ExtensionContext) {
        val before = context.getStore(NAMESPACE).remove(INODES_KEY) as? Set<Pair<Long, Long>> ?: return
        val leaked = ResourceLeakAssertions.snapshotOpenFdInodes() - before
        if (leaked.isNotEmpty()) {
            throw AssertionError("FreshJvmFdLeakGuard (${context.displayName}) detected ${leaked.size} leaked OS fd inode(s): $leaked")
        }
    }

    private companion object {
        val NAMESPACE: Namespace = Namespace.create(FreshJvmFdLeakGuard::class.java)
        const val INODES_KEY = "inodes"
    }
}

/**
 * Suite-level JUnit Platform [LauncherSessionListener] verifying that zero tracked [NativeArena]
 * instances and zero live Mazewall-owned threads remain open when a test JVM session closes, and
 * that [SubprocessEpollPoller.shared] (if initialized) had zero dangling registrations.
 *
 * Unlike `TestExecutionListener`, JUnit Platform propagates exceptions thrown from
 * [launcherSessionClosed] so leaks reliably fail the Gradle/CI build. Owned [FdEpoch] deltas are
 * enforced per-test by [GuardResourceLeaks], [ResourceLeakAssertions.assertNoResourceLeaks], and
 * fault-injection suites (since unit tests hold static `TestFileDescriptors.adopt` fixtures).
 *
 * Opt out temporarily only for diagnostics with `-Dmazewall.leakAudit=false`.
 */
@OptIn(MazewallInternal::class)
public class NativeArenaSuiteLeakListener : LauncherSessionListener {
    override fun launcherSessionClosed(session: LauncherSession) {
        if (System.getProperty("mazewall.leakAudit")?.equals("false", ignoreCase = true) == true) return
        val failures = ArrayList<String>()
        try {
            SubprocessEpollPoller.closeSharedIfInitialized()
        } catch (pollerFailure: IllegalStateException) {
            failures.add(pollerFailure.message ?: pollerFailure.javaClass.simpleName)
        }
        val leakedArenas = NativeArena.snapshotLive()
        val leakedRealFds = FdEpoch.snapshotRealOwned()
        val failOnFds = !System.getProperty("mazewall.leakAudit.fds").equals("false", ignoreCase = true)
        if (leakedArenas.isNotEmpty() || (failOnFds && leakedRealFds.isNotEmpty())) {
            val reportFds = if (failOnFds) leakedRealFds else emptyList()
            failures.add(ResourceLeakAssertions.formatLeakReport("NativeArenaSuiteLeakListener", leakedArenas, reportFds))
        }
        if (!failOnFds && leakedRealFds.isNotEmpty()) {
            System.err.println(ResourceLeakAssertions.formatLeakReport("NativeArenaSuiteLeakListener [warn]", emptyList(), leakedRealFds))
        }
        val leakedMappings = NativeMapping.snapshotLive()
        if (leakedMappings.isNotEmpty()) {
            failures.add(
                "NativeArenaSuiteLeakListener detected ${leakedMappings.size} live NativeMapping(s): " +
                    leakedMappings.joinToString(", ") { "id=${it.id}(addr=${it.address}, len=${it.length})" },
            )
        }
        val gcRescues = SubprocessPipeCleaner.drainGcRescues()
        val gcRescueTests = SubprocessPipeCleaner.drainGcRescueTestNames()
        if (gcRescues > 0L) {
            val attribution = if (gcRescueTests.isNotEmpty()) " (tests: ${gcRescueTests.sorted().joinToString(", ")})" else ""
            val report = "NativeArenaSuiteLeakListener detected $gcRescues unclosed descriptor(s) rescued by SubprocessPipeCleaner GC fallback$attribution"
            if (!System.getProperty("mazewall.leakAudit.gcRescues").equals("false", ignoreCase = true)) {
                failures.add(report)
            } else {
                System.err.println(report)
            }
        }
        val liveDescendants =
            ProcessHandle
                .current()
                .descendants()
                .filter { it.isAlive }
                .toList()
        if (liveDescendants.isNotEmpty()) {
            val report =
                "NativeArenaSuiteLeakListener detected ${liveDescendants.size} live descendant process(es): " +
                    liveDescendants.joinToString(", ") { "pid=${it.pid()}" }
            if (!System.getProperty("mazewall.leakAudit.descendants").equals("false", ignoreCase = true)) {
                failures.add(report)
            } else {
                System.err.println(report)
            }
        }
        val leakedThreads = findLiveMazewallThreads()
        if (leakedThreads.isNotEmpty()) {
            val report =
                "NativeArenaSuiteLeakListener detected ${leakedThreads.size} live Mazewall thread(s): " +
                    leakedThreads.joinToString(", ") { "${it.name}(id=${it.threadId()}, state=${it.state})" }
            if (System.getProperty("mazewall.leakAudit.threads")?.equals("true", ignoreCase = true) == true) {
                failures.add(report)
            } else {
                System.err.println(report)
            }
        }
        if (failures.isNotEmpty()) {
            throw AssertionError(failures.joinToString("\n"))
        }
    }

    private fun findLiveMazewallThreads(): List<Thread> {
        val current = Thread.currentThread()
        var matches = snapshotMazewallThreads(current)
        if (matches.isEmpty()) return emptyList()
        val deadlineNanos = System.nanoTime() + THREAD_SETTLE_NANOS
        while (matches.isNotEmpty() && (deadlineNanos - System.nanoTime()) > 0L) {
            val remainingMs = (((deadlineNanos - System.nanoTime()) - 1L) / 1_000_000L + 1L).coerceIn(1L, 25L)
            try {
                matches.first().join(remainingMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
            matches = snapshotMazewallThreads(current)
        }
        return matches
    }

    private fun snapshotMazewallThreads(current: Thread): List<Thread> =
        Thread
            .getAllStackTraces()
            .keys
            .filter { thread ->
                thread !== current &&
                    thread.isAlive &&
                    OWNED_THREAD_PREFIXES.any { prefix -> thread.name.startsWith(prefix) }
            }.sortedBy { it.name }

    private companion object {
        val OWNED_THREAD_PREFIXES =
            listOf(
                "mazewall-",
                "supervisor-",
                "portal-",
                "seccomp-",
                "live-supervisor-",
                "live-validation-",
                "trace-listener-",
                "trace-collector-",
                "profiler-preparation",
                "sbob-observe-",
                "sbob-enclave-",
            )
        const val THREAD_SETTLE_NANOS = 1_000_000_000L
    }
}
