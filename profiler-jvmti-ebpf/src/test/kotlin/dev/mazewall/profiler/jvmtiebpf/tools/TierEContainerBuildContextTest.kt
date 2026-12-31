package dev.mazewall.profiler.jvmtiebpf.tools

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class TierEContainerBuildContextTest {
    @Test
    fun `stages only Containerfile and removes temp build context afterwards`(
        @TempDir root: Path,
    ) {
        val containerfile = Files.createDirectories(root.resolve("infra/dev")).resolve("Containerfile")
        val content = "FROM scratch\n".toByteArray()
        Files.write(containerfile, content)
        Files.writeString(root.resolve("secret-sibling.txt"), "must-not-stage")

        var capturedContext: Path? = null
        val outcome = withMinimalContainerfileContext(containerfile) { staged, context ->
            capturedContext = context
            val entries = Files.list(context).use { it.toList() }
            assertEquals(listOf(staged), entries)
            assertEquals("Containerfile", staged.fileName.toString())
            assertArrayEquals(content, Files.readAllBytes(staged))
            "ok"
        }
        assertEquals("ok", outcome)
        assertFalse(Files.exists(requireNotNull(capturedContext)))

        var failingContext: Path? = null
        assertThrows(IllegalStateException::class.java) {
            withMinimalContainerfileContext(containerfile) { _, context ->
                failingContext = context
                error("boom")
            }
        }
        assertFalse(Files.exists(requireNotNull(failingContext)))
    }
}
