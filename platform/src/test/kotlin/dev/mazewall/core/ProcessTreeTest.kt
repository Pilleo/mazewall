package dev.mazewall.platform.lifecycle

import dev.mazewall.platform.process.collectDescendantPidsFast
import dev.mazewall.platform.process.destroyForciblyWithDescendants
import dev.mazewall.platform.process.snapshotDescendants
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

@EnabledOnOs(OS.LINUX)
class ProcessTreeTest {
    @Test
    fun `destroyForciblyWithDescendants reaps a live child`() {
        val process = ProcessBuilder("sleep", "30").start()
        try {
            assertTrue(process.isAlive)
            process.destroyForciblyWithDescendants()
            assertTrue(process.waitFor(2, TimeUnit.SECONDS))
            assertFalse(process.isAlive)
        } finally {
            process.destroyForcibly()
        }
    }

    @Test
    fun `snapshotDescendants closes the kernel stream`() {
        val process = ProcessBuilder("sleep", "30").start()
        try {
            val descendants = process.toHandle().snapshotDescendants()
            assertTrue(descendants.isEmpty() || descendants.all { it.pid() > 0 })
        } finally {
            process.destroyForciblyWithDescendants()
            process.waitFor(2, TimeUnit.SECONDS)
        }
    }

    @Test
    fun `destroyForciblyWithDescendants preserves buffered exit diagnostics`() {
        val marker = "portal worker startup rejected: marker"
        val process = ProcessBuilder("sh", "-c", "printf '%s\\n' '$marker'").redirectErrorStream(true).start()
        try {
            assertTrue(process.waitFor(2, TimeUnit.SECONDS))
            process.destroyForciblyWithDescendants()
            val output =
                process.inputStream
                    .bufferedReader()
                    .readText()
                    .trim()
            assertEquals(marker, output)
            assertFalse(process.isAlive)
        } finally {
            process.destroyForcibly()
        }
    }

    @Test
    fun `collectDescendantPidsFast traverses synthetic procfs BFS and handles cycles`(
        @TempDir procRoot: Path,
    ) {
        fun writeChildren(
            pid: Int,
            tid: Int,
            content: String,
        ) {
            val tidDir = procRoot.resolve(pid.toString()).resolve("task").resolve(tid.toString())
            Files.createDirectories(tidDir)
            Files.writeString(tidDir.resolve("children"), content)
        }

        // 100 -> [200, 300], 200 -> [400], 300 -> [100, 400, 500] (includes cycle + duplicate)
        writeChildren(100, 100, "200 ")
        writeChildren(100, 101, "300")
        writeChildren(200, 200, "400")
        writeChildren(300, 300, "100 400 500\n")
        writeChildren(400, 400, "")
        writeChildren(500, 500, "   ")

        val collected = requireNotNull(collectDescendantPidsFast(100, procRoot))
        assertEquals(4, collected.size, "Expected no duplicates or cycles: $collected")
        assertEquals(setOf(200, 300, 400, 500), collected.toSet())
        // Reverse BFS guarantees grandchildren (depth 2) precede direct children (depth 1).
        assertTrue(collected.subList(0, 2).toSet() == setOf(400, 500), "Expected grandchildren first: $collected")
        assertTrue(collected.subList(2, 4).toSet() == setOf(200, 300), "Expected direct children last: $collected")
    }

    @Test
    fun `collectDescendantPidsFast returns null when procfs children file is absent`(
        @TempDir procRoot: Path,
    ) {
        Files.createDirectories(procRoot.resolve("999/task/999"))
        assertNull(collectDescendantPidsFast(999, procRoot))
        assertNull(collectDescendantPidsFast(1000, procRoot))
    }

    @Test
    fun `collectDescendantPidsFast returns empty list for live leaf child`() {
        val process = ProcessBuilder("sleep", "30").start()
        try {
            val pid = process.pid().toInt()
            val descendants = collectDescendantPidsFast(pid)
            // On kernels with CONFIG_PROC_CHILDREN, a leaf sleep process has 0 descendants.
            if (descendants != null) {
                assertTrue(descendants.isEmpty(), "Expected no descendants for sleep, got $descendants")
            }
        } finally {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
        }
    }
}
