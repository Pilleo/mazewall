package io.mazewall.core

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdEpoch
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.MazewallInternal
import org.junit.jupiter.api.extension.AfterEachCallback
import org.junit.jupiter.api.extension.BeforeEachCallback
import org.junit.jupiter.api.extension.ExtendWith
import org.junit.jupiter.api.extension.ExtensionContext
import org.junit.jupiter.api.extension.ExtensionContext.Namespace
import org.junit.platform.launcher.TestExecutionListener
import org.junit.platform.launcher.TestPlan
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
                    .take(8)
                    .joinToString("\n") { "      $it" },
                )
            }
        }
        for (fd in leakedFds) {
            out.append("\n  - OwnedFileDescriptor(fd=${fd.fd}, generation=${fd.generation})")
            fd.allocationSite?.let { site ->
                out.append(" adopted at:\n").append(
                    site
                    .stackTraceToString()
                    .lineSequence()
                    .take(8)
                    .joinToString("\n") { "      $it" },
                )
            }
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
 * Suite-level JUnit Platform listener verifying that zero tracked [NativeArena] instances remain
 * open when a test JVM fork finishes. Opt out temporarily only for diagnostics with
 * `-Dmazewall.leakAudit=false`.
 */
@OptIn(MazewallInternal::class)
public class NativeArenaSuiteLeakListener : TestExecutionListener {
    override fun testPlanExecutionFinished(testPlan: TestPlan) {
        if (System.getProperty("mazewall.leakAudit")?.equals("true", ignoreCase = true) != true) return
        val leakedArenas = NativeArena.snapshotLive()
        if (leakedArenas.isNotEmpty()) {
            throw AssertionError(
                ResourceLeakAssertions.formatLeakReport("NativeArenaSuiteLeakListener", leakedArenas, emptyList()),
            )
        }
    }
}
