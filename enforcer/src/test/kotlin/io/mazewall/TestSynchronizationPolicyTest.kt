package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path

class TestSynchronizationPolicyTest {
    @Test
    fun `test synchronization has observable barriers instead of fixed sleeps`() {
        val root = generateSequence(Path.of("").toAbsolutePath()) { it.parent }
            .first { Files.isDirectory(it.resolve("enforcer/src")) }
        val roots = listOf("enforcer", "platform", "profiler", "portal", "portal-worker", "portal-codegen")
            .flatMap { module ->
                listOf(
                    "$module/src/test",
                    "$module/src/integrationTest",
                    "$module/src/freshJvmTest",
                    "$module/src/confinedIntegrationTest",
                    "$module/src/rootfulContainerTest",
                )
            } +
            listOf(
                "test-support/shared/src/main",
                "test-support/containers/src/main",
                "test-support/enforcer-fixtures/src/main",
                "test-support/native-fixtures/src/main",
                "tests/repository/src/test/kotlin/io/mazewall/IsolatedProcessLifecycleFixture.kt",
                "tests/repository/src/test/kotlin/io/mazewall/testing/containers/EnabledIfRootfulContainerAvailable.kt",
            )
        val violations = roots.flatMap { relative ->
            val directory = root.resolve(relative)
            if (!Files.exists(directory)) {
                emptyList()
            } else {
                Files.walk(directory).use { paths ->
                paths.filter { Files.isRegularFile(it) && it.toString().endsWith(".kt") }.toList().flatMap { file ->
                    Files.readAllLines(file).mapIndexedNotNull { index, line ->
                        if (line.contains("Thread" + ".sleep(") && !line.contains("// Workload delay:")) {
                            "${root.relativize(file)}:${index + 1}: ${line.trim()}"
                        } else {
                            null
                        }
                    }
                }
            }
            }
        }
        assertTrue(violations.isEmpty(), "Fixed synchronization sleeps need observable barriers:\n${violations.joinToString("\n")}")
    }
}
