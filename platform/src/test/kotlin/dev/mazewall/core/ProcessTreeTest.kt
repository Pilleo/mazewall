package dev.mazewall.platform.lifecycle

import dev.mazewall.platform.process.destroyForciblyWithDescendants
import dev.mazewall.platform.process.snapshotDescendants
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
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
}
