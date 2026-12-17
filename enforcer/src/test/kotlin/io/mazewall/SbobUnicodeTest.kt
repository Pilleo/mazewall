package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

class SbobUnicodeTest {
    @Test
    fun `should parse unicode escape sequences in paths`() {
        // Skip if the system file encoding cannot handle non-ASCII characters
        try {
            java.nio.file.Paths
                .get("/opt/caf\u00e9")
        } catch (e: java.nio.file.InvalidPathException) {
            assumeTrue(false, "System filesystem encoding does not support non-ASCII characters: ${e.message}")
            return
        }

        // /opt/café in SBOB v0.4.0 JSON with unicode escape
        val json = """
            {
                "apiVersion": "profiles.sbob/v1beta1",
                "kind": "RuntimeProfile",
                "metadata": { "name": "unicode-test" },
                "spec": {
                    "opens": [
                        { "path": "/opt/caf\u00e9", "flags": ["O_RDONLY"] }
                    ]
                }
            }
        """.trimIndent()

        val policy = SbobParser.parseToPolicy(json)
        val allowedPaths = policy.allowedFsReadPaths.map { it.value }

        assertTrue(allowedPaths.any { it.endsWith("/opt/café") }, "Path should contain café, but was: $allowedPaths")
    }
}
