@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.LeakedThreadInfo
import dev.mazewall.kernelhound.internal.testing.NativeTaskEntry
import dev.mazewall.kernelhound.internal.testing.NativeTaskKey
import dev.mazewall.kernelhound.internal.testing.NativeTaskSnapshot
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class NativeTaskSnapshotTest {
    private fun statLine(
        tid: Int,
        comm: String,
        startTimeTicks: Long,
        state: Char = 'S',
        ppid: Int = 1,
    ): String {
        // 22 total fields: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt
        // utime stime cutime cstime priority nice num_threads itrealvalue starttime
        val tail = "$state $ppid 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 $startTimeTicks"
        return "$tid ($comm) $tail\n"
    }

    private fun writeTask(
        root: Path,
        tid: Int,
        comm: String,
        startTimeTicks: Long,
    ): Path {
        val dir = Files.createDirectory(root.resolve(tid.toString()))
        Files.writeString(dir.resolve("stat"), statLine(tid, comm, startTimeTicks))
        Files.writeString(dir.resolve("comm"), "$comm\n")
        return dir
    }

    @Test
    fun `detects tid reuse via starttime ticks`() {
        val before =
            mapOf(
                NativeTaskKey(tid = 100, startTimeTicks = 1000L) to
                    NativeTaskEntry(NativeTaskKey(100, 1000L), "old-worker"),
            )
        val after =
            mapOf(
                NativeTaskKey(tid = 100, startTimeTicks = 2000L) to
                    NativeTaskEntry(NativeTaskKey(100, 2000L), "new-worker"),
            )

        val leaked = NativeTaskSnapshot.findLeakedTasks(before, after)

        assertEquals(1, leaked.size)
        assertEquals(100, leaked[0].key.tid)
        assertEquals(2000L, leaked[0].key.startTimeTicks)
        assertEquals("new-worker", leaked[0].comm)
    }

    @Test
    fun `same tid and starttime is not reported as leaked`() {
        val key = NativeTaskKey(tid = 42, startTimeTicks = 500L)
        val entry = NativeTaskEntry(key, "existing-worker")
        val leaked = NativeTaskSnapshot.findLeakedTasks(mapOf(key to entry), mapOf(key to entry))
        assertTrue(leaked.isEmpty())
    }

    @Test
    fun `ignores ENOENT when task files disappear mid-scan`(
        @TempDir tempDir: Path,
    ) {
        writeTask(tempDir, tid = 10, comm = "alive-worker", startTimeTicks = 111L)
        // Missing stat file
        val missingStat = Files.createDirectory(tempDir.resolve("11"))
        Files.writeString(missingStat.resolve("comm"), "vanishing-stat\n")
        // Missing comm file
        val missingComm = Files.createDirectory(tempDir.resolve("12"))
        Files.writeString(missingComm.resolve("stat"), statLine(12, "vanishing-comm", 222L))
        // Non-numeric entry is ignored
        Files.createDirectory(tempDir.resolve("not-a-tid"))

        val snapshot = NativeTaskSnapshot.readSnapshot(tempDir)

        assertEquals(1, snapshot.size)
        assertEquals("alive-worker", snapshot[NativeTaskKey(10, 111L)]?.comm)
        assertNull(NativeTaskSnapshot.readTaskEntry(tempDir.resolve("999"), 999))
    }

    @Test
    fun `handles malformed and unavailable stat via ProcStatParser`(
        @TempDir tempDir: Path,
    ) {
        val malformed = Files.createDirectory(tempDir.resolve("20"))
        Files.writeString(malformed.resolve("stat"), "broken-stat-line\n")
        Files.writeString(malformed.resolve("comm"), "broken\n")

        val blank = Files.createDirectory(tempDir.resolve("21"))
        Files.writeString(blank.resolve("stat"), "   \n")
        Files.writeString(blank.resolve("comm"), "blank\n")

        val nestedParen = Files.createDirectory(tempDir.resolve("22"))
        Files.writeString(nestedParen.resolve("stat"), statLine(22, "a (b) c", 333L))
        Files.writeString(nestedParen.resolve("comm"), "a (b) c\n")

        val snapshot = NativeTaskSnapshot.readSnapshot(tempDir)

        assertEquals(1, snapshot.size)
        assertEquals("a (b) c", snapshot[NativeTaskKey(22, 333L)]?.comm)
    }

    @Test
    fun `exact 15-byte comm allowlist filters mazewall and jdk workers`() {
        val expectedAllowlist =
            setOf(
                "mazewall-conten",
                "mazewall-barrie",
                "mazewall-test-i",
                "mazewall-test-t",
                "mazewall-test-s",
                "supervisor-sock",
                "seccomp-install",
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
        assertEquals(expectedAllowlist, NativeTaskSnapshot.JVM_WORKER_COMM_ALLOWLIST)
        for (comm in expectedAllowlist) {
            assertTrue(NativeTaskSnapshot.isAllowlistedComm(comm), "Expected allowlisted: $comm")
        }
        assertTrue(NativeTaskSnapshot.isAllowlistedComm("GC Thread#0"))
        assertTrue(NativeTaskSnapshot.isAllowlistedComm("GC Thread#12"))
        assertFalse(NativeTaskSnapshot.isAllowlistedComm("mw-test-supervi"))
        assertFalse(NativeTaskSnapshot.isAllowlistedComm("custom-native"))

        val after =
            mapOf(
                NativeTaskKey(1, 10L) to NativeTaskEntry(NativeTaskKey(1, 10L), "mazewall-test-s"),
                NativeTaskKey(2, 20L) to NativeTaskEntry(NativeTaskKey(2, 20L), "GC Thread#3"),
                NativeTaskKey(3, 30L) to NativeTaskEntry(NativeTaskKey(3, 30L), "custom-native"),
            )
        val leaked = NativeTaskSnapshot.findLeakedTasks(emptyMap(), after)
        assertEquals(listOf("custom-native"), leaked.map { it.comm })
    }

    @Test
    fun `deduplicates platform threads by comm and known tid without dropping extras`() {
        val native =
            listOf(
                NativeTaskEntry(NativeTaskKey(101, 10L), "leaked-worker-a"),
                NativeTaskEntry(NativeTaskKey(102, 20L), "leaked-worker-a"),
                NativeTaskEntry(NativeTaskKey(103, 30L), "native-only"),
                NativeTaskEntry(NativeTaskKey(104, 40L), "known-tid-task"),
            )
        val platform =
            listOf(
                LeakedThreadInfo(
                    id = 55L,
                    name = "leaked-worker-abc123",
                    isDaemon = false,
                    state = Thread.State.RUNNABLE,
                    stackTrace = emptyList(),
                ),
            )

        val deduped =
            NativeTaskSnapshot.deduplicateAgainstPlatformThreads(
                leakedNative = native,
                leakedPlatformThreads = platform,
                knownLeakedPlatformTids = setOf(104),
            )

        assertEquals(listOf(102, 103), deduped.map { it.key.tid })
        assertTrue(NativeTaskSnapshot.deduplicateAgainstPlatformThreads(emptyList(), platform).isEmpty())
        assertEquals(native, NativeTaskSnapshot.deduplicateAgainstPlatformThreads(native, emptyList()))
    }

    @Test
    fun `truncates linux comm on UTF-8 code point boundary`() {
        assertEquals("short", NativeTaskSnapshot.truncateLinuxComm("short"))
        assertEquals("123456789012345", NativeTaskSnapshot.truncateLinuxComm("1234567890123456789"))
        // 14 ASCII bytes + 2-byte UTF-8 char 'é' = 16 bytes -> truncates cleanly to 14 bytes
        assertEquals("12345678901234", NativeTaskSnapshot.truncateLinuxComm("12345678901234é"))
    }

    @Test
    fun `builds process-global leak violation and diagnostic hint`() {
        val entry = NativeTaskEntry(NativeTaskKey(tid = 777, startTimeTicks = 888L), comm = "orphan-pthread")
        val violation = NativeTaskSnapshot.buildLeakViolation(entry, "my-scope")

        assertEquals(ViolationRule.NATIVE_THREAD_LEAK_DETECTED, violation.rule)
        assertEquals(777, violation.tid)
        assertEquals(-1L, violation.logicalThreadId)
        assertEquals("orphan-pthread", violation.threadName)
        assertFalse(violation.isVirtualThread)
        assertTrue(violation.afterScopeClose)
        assertTrue(violation.processGlobal)
        assertTrue(violation.detail.contains("orphan-pthread"))
        assertTrue(violation.detail.contains("tid=777"))
        assertTrue(violation.detail.contains("starttime=888"))
        assertTrue(violation.detail.contains("my-scope"))
        assertTrue(ViolationDiagnostics.remediationHint(ViolationRule.NATIVE_THREAD_LEAK_DETECTED).isNotBlank())
    }

    @Test
    fun `capture respects onUnsupportedPlatform policy`(
        @TempDir tempDir: Path,
    ) {
        val nonExistent = tempDir.resolve("missing-proc-task")
        assertFailsWith<UnsupportedPlatformException> {
            NativeTaskSnapshot.capture(OnUnsupportedPlatform.FAIL_ALWAYS, procTaskDir = nonExistent, isLinux = false)
        }
        assertFailsWith<UnsupportedKernelFeatureException> {
            NativeTaskSnapshot.capture(OnUnsupportedPlatform.FAIL_ALWAYS, procTaskDir = nonExistent, isLinux = true)
        }
        assertFailsWith<UnsupportedKernelFeatureException> {
            NativeTaskSnapshot.capture(OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX, procTaskDir = nonExistent, isLinux = true)
        }
    }

    @Test
    fun `IoBoundarySpec tracks forbidNativeThreadLeaks in equals hashCode and toString`() {
        val disabled = IoBoundarySpec.builder().scopeName("s").build()
        val enabled =
            IoBoundarySpec
                .builder()
                .scopeName("s")
                .threadLeakPolicy(
                    dev.mazewall.kernelhound.api.ThreadLeakPolicy
                    .forbidNative(),
                ).build()
        val enabledExplicit =
            IoBoundarySpec
                .builder()
                .scopeName("s")
                .threadLeakPolicy(
                    dev.mazewall.kernelhound.api.ThreadLeakPolicy
                    .forbidNative(),
                ).build()

        assertFalse((disabled.threadLeakPolicy as? dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid)?.nativeOsThreads ?: false)
        assertTrue((enabled.threadLeakPolicy as dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid).nativeOsThreads)
        assertNotEquals(disabled, enabled)
        assertNotEquals(disabled.hashCode(), enabled.hashCode())
        assertEquals(enabled, enabledExplicit)
        assertEquals(enabled.hashCode(), enabledExplicit.hashCode())
        assertTrue(enabled.toString().contains("nativeOsThreads=true"))
        assertTrue(disabled.toString().contains("threadLeakPolicy=Ignore"))
    }

    @Test
    fun `evaluator emits native leak violation and deduplicates when forbidThreadLeaks is enabled`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("dedup-scope")
                .threadLeakPolicy(
                    dev.mazewall.kernelhound.api.ThreadLeakPolicy
                    .forbidAll(),
                ).build()
        val evaluator = IoBoundaryEvaluator(spec)
        val platformLeak =
            LeakedThreadInfo(
                id = 12L,
                name = "dup-worker-name-1234",
                isDaemon = false,
                state = Thread.State.RUNNABLE,
                stackTrace = emptyList(),
            )
        val nativeLeaks =
            listOf(
                NativeTaskEntry(NativeTaskKey(201, 1L), "dup-worker-name"),
                NativeTaskEntry(NativeTaskKey(202, 2L), "raw-pthread"),
            )

        evaluator.finalizeScope(
            tcpBytesDelta = 0L,
            beforeDescriptors = emptySet(),
            afterDescriptors = emptySet(),
            leakedThreads = listOf(platformLeak),
            leakedNativeTasks = nativeLeaks,
        )

        val violations = evaluator.violations()
        assertEquals(2, violations.size)
        val jvmLeak = violations.single { it.rule == ViolationRule.THREAD_LEAK_DETECTED }
        val nativeLeak = violations.single { it.rule == ViolationRule.NATIVE_THREAD_LEAK_DETECTED }
        assertFalse(jvmLeak.processGlobal)
        assertTrue(nativeLeak.processGlobal)
        assertEquals("raw-pthread", nativeLeak.threadName)
        assertEquals(-1L, nativeLeak.logicalThreadId)
    }
}
