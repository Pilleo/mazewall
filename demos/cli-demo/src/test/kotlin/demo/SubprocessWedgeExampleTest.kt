package demo

import dev.mazewall.enforcer.api.Platform
import org.junit.jupiter.api.Test
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SubprocessWedgeExampleTest {
    @Test
    fun `MazewallProcess confines child binary to workspace without affecting host JVM`() {
        check(Platform.isSupported()) { "Subprocess wedge example requires Linux Seccomp and Landlock" }
        DemoFixture.create("subprocess-wedge-test").use { fixture ->
            val outcome = runSubprocessWedgeDemo(fixture.root)
            assertEquals("approved workspace payload", outcome.allowedOutput)
            assertTrue(outcome.deniedStderr.contains("Permission denied", ignoreCase = true))
            assertTrue(outcome.shellOutStderr.isNotBlank())
            assertEquals("host secret", outcome.hostSiblingContent)

            // Host JVM remains completely unrestricted after child sandbox runs.
            val checkFile = Files.writeString(fixture.root.resolve("post-host.txt"), "ok")
            assertEquals("ok", Files.readString(checkFile))
        }
    }
}
