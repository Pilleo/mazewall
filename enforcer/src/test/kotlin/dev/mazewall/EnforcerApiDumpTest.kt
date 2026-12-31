package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertFalse

class EnforcerApiDumpTest {
    @Test
    fun `public enforcer API does not expose containment implementation packages`() {
        val apiDump = sequenceOf(Path.of("api", "enforcer.api"), Path.of("enforcer", "api", "enforcer.api"))
            .firstOrNull(Files::isRegularFile)
            ?.let(Files::readString)
            ?: error("Cannot locate enforcer.api")

        listOf(
            "dev/mazewall/enforcer/supervisor/",
            "dev/mazewall/ffi/networking/",
            "dev/mazewall/landlock/",
            "dev/mazewall/seccomp/",
            "dev/mazewall/sbob/",
        ).forEach { forbiddenPackage ->
            assertFalse(apiDump.contains(forbiddenPackage), "enforcer.api exposes $forbiddenPackage")
        }
    }
}
