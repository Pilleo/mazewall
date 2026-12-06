package io.mazewall.demo.koog

import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.Platform
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import java.nio.file.Files

@Tag("presentation")
@DisplayName("05 — Cross an explicit process boundary with a generated Koog tool")
class PortalPresentationTest {
    @Test
    @DisplayName("05.1 — Typed bounded data enters a distinct protected child, then the child retires")
    fun generatedProcessTool() {
        check(Platform.isSupported()) { "The process-service showcase requires actual Linux containment" }
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "portalBody")
    }

    @Suppress("unused")
    fun portalBody() = runBlocking {
        val root = Files.createTempDirectory("mazewall-presentation-portal-")
        var retired = false
        DemoWorkspace(root) { retired }.use {
            runPortalExample(root.resolve("worker-cache"))
            retired = true
            println("NEXT: apply the same explicit contract to framework-managed operations and transactions.")
        }
    }
}
