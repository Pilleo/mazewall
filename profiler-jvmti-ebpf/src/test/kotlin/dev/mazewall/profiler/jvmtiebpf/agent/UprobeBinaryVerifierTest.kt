package dev.mazewall.profiler.jvmtiebpf.agent

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class UprobeBinaryVerifierTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `parseExecutableRanges selects only executable mappings`() {
        val sample =
            """
            7f1200000000-7f1200010000 r--p 00000000 08:01 1234 /usr/lib/libfoo.so
            7f1200010000-7f1200020000 r-xp 00010000 08:01 1234 /usr/lib/libfoo.so
            7f1200020000-7f1200030000 rw-p 00020000 08:01 1234 /usr/lib/libfoo.so
            7f1200030000-7f1200040000 r-xp 00000000 08:01 5678 /opt/libmazewall_jvmti_ebpf_profiler.so
            """.trimIndent()
        assertEquals(
            listOf("7f1200010000-7f1200020000", "7f1200030000-7f1200040000"),
            UprobeBinaryVerifier.parseExecutableRanges(sample),
        )
    }

    @Test
    fun `verifyMappedBinary matches identical dev and ino through map_files symlink and rejects mismatch`() {
        val procRoot = tempDir.resolve("proc")
        val pid = 4242
        val mapFilesDir = procRoot.resolve("$pid/map_files")
        Files.createDirectories(mapFilesDir)
        val agentLib = Files.writeString(tempDir.resolve("libagent.so"), "agent-binary")
        val otherLib = Files.writeString(tempDir.resolve("libother.so"), "other-binary")
        val range = "7f1200030000-7f1200040000"
        val mapFilesEntry = mapFilesDir.resolve(range)
        Files.createSymbolicLink(mapFilesEntry, agentLib)
        Files.writeString(
            procRoot.resolve("$pid/maps"),
            "$range r-xp 00000000 08:01 1 $agentLib\n",
        )

        val matched =
            assertIs<UprobeBinaryVerification.Matched>(
                UprobeBinaryVerifier.verifyMappedBinary(pid, agentLib, procRoot),
            )
        assertEquals(mapFilesEntry, matched.mapFilesPath)
        assertTrue(matched.ino > 0L)

        val notMapped =
            assertIs<UprobeBinaryVerification.NotMapped>(
                UprobeBinaryVerifier.verifyMappedBinary(pid, otherLib, procRoot),
            )
        assertEquals(1, notMapped.checkedMappings)
    }

    @Test
    fun `verifyMappedBinary reports Unreadable when proc maps or unprivileged map_files cannot be read`() {
        val dummyLib = Files.writeString(tempDir.resolve("dummy.so"), "stub")
        val missingProc = tempDir.resolve("missing-proc")
        val unreadable =
            assertIs<UprobeBinaryVerification.Unreadable>(
                UprobeBinaryVerifier.verifyMappedBinary(99999, dummyLib, missingProc),
            )
        assertTrue(unreadable.reason.contains("maps"))

        val selfPid = ProcessHandle.current().pid().toInt()
        val mappedLibPath =
            Files
                .readAllLines(Path.of("/proc/self/maps"))
                .asSequence()
                .filter { " r-xp " in it && ".so" in it }
                .map { it.substringAfterLast(' ').trim() }
                .map(Path::of)
                .first { Files.isRegularFile(it) }
        val live = UprobeBinaryVerifier.verifyMappedBinary(selfPid, mappedLibPath)
        assertTrue(
            live is UprobeBinaryVerification.Matched || live is UprobeBinaryVerification.Unreadable,
            "Expected Matched (privileged) or Unreadable (unprivileged map_files), got $live",
        )
    }
}
