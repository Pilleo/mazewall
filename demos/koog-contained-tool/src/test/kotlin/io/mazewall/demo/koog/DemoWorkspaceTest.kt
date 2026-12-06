package io.mazewall.demo.koog

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

class DemoWorkspaceTest {
    @Test
    fun `workspace survives failed retirement and is deleted on confirmed retry`(@TempDir parent: Path) {
        val root = Files.createDirectory(parent.resolve("workspace"))
        val cache = Files.writeString(root.resolve("worker-cache"), "owned input")
        val original = IllegalStateException("example failed")
        var retired = false
        val workspace = DemoWorkspace(root) { retired }
        assertSame(original, assertFailsWith<IllegalStateException> { workspace.use { throw original } })
        assertTrue(Files.exists(cache))
        assertTrue(original.suppressed.single().message.orEmpty().contains(root.toString()))

        retired = true
        workspace.close()
        assertFalse(Files.exists(root))
    }
}
