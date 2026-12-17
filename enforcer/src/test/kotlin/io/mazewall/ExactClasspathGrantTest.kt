package io.mazewall.enforcer.api

import io.mazewall.enforcer.internal.JvmClasspathPaths
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ExactClasspathGrantTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `classpath files remain exact while resource directories retain directory scope`() {
        val artifact = Files.writeString(directory.resolve("parser.jar"), "artifact")
        val resources = Files.createDirectory(directory.resolve("resources"))
        val missing = directory.resolve("missing.jar")
        val resolved =
            JvmClasspathPaths
                .resolve(
                    javaHome = null,
                    classPath = listOf(artifact, resources, missing).joinToString(File.pathSeparator),
                ).map { it.value }
                .toSet()
        assertEquals(setOf(artifact.toString(), resources.toString()), resolved)

        val livePolicy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowJvmClasspath().build()
        assertTrue(livePolicy.definition.allowedFsReadPaths.isNotEmpty())
    }
}
