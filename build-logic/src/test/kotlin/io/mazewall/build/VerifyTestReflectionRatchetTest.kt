package io.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class VerifyTestReflectionRatchetTest {
    @Test
    fun `clean tree and empty allowlist pass without violations`() {
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath =
                    mapOf(
                        "enforcer/src/test/kotlin/CleanTest.kt" to "import org.junit.jupiter.api.Test\nclass CleanTest\n",
                    ),
                allowlistLines = emptyList(),
            )
        assertFalse(evaluation.hasViolations)
        assertEquals(emptyList<String>(), evaluation.unallowlisted)
        assertEquals(emptyList<String>(), evaluation.staleAllowlistEntries)
        assertEquals(emptyList<String>(), evaluation.duplicateAllowlistEntries)
    }

    @Test
    fun `exact allowlisted files with comments and blank lines pass`() {
        val path = "enforcer/src/test/kotlin/AllowedTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath =
                    mapOf(
                        path to "import java.lang.reflect.Method\nclass AllowedTest\n",
                        "enforcer/src/test/kotlin/CleanTest.kt" to "class CleanTest\n",
                    ),
                allowlistLines = listOf("# comment", "", "  $path  "),
            )
        assertFalse(evaluation.hasViolations)
    }

    @Test
    fun `unallowlisted wildcard import or qualified java lang reflect usage fails`() {
        val wildcardFile = "platform/src/test/kotlin/WildcardTest.kt"
        val qualifiedFile = "profiler/src/test/java/QualifiedTest.java"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath =
                    mapOf(
                        wildcardFile to "import java.lang.reflect.*\nclass WildcardTest\n",
                        qualifiedFile to "class QualifiedTest { java.lang.reflect.Field field; }\n",
                    ),
                allowlistLines = emptyList(),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(listOf(wildcardFile, qualifiedFile), evaluation.unallowlisted)
        val formatted = evaluation.formatMessage()
        assertTrue(wildcardFile in formatted)
        assertTrue(qualifiedFile in formatted)
    }

    @Test
    fun `stale allowlist entry fails with stale path`() {
        val stalePath = "enforcer/src/test/kotlin/CleanedUpTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath = mapOf(stalePath to "class CleanedUpTest\n"),
                allowlistLines = listOf(stalePath, "enforcer/src/test/kotlin/DeletedTest.kt"),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(
            listOf(
                stalePath,
                "enforcer/src/test/kotlin/DeletedTest.kt",
            ),
            evaluation.staleAllowlistEntries,
        )
        assertTrue(stalePath in evaluation.formatMessage())
    }

    @Test
    fun `duplicate allowlist entries fail and scanRepository walks kt and java while skipping missing roots`(
        @TempDir tempDir: Path,
    ) {
        val kotlinTest = tempDir.resolve("enforcer/src/test/kotlin/KotlinReflectionTest.kt")
        val javaTest = tempDir.resolve("platform/src/test/java/JavaReflectionTest.java")
        Files.createDirectories(kotlinTest.parent)
        Files.createDirectories(javaTest.parent)
        Files.writeString(kotlinTest, "import java.lang.reflect.Constructor\nclass KotlinReflectionTest\n")
        Files.writeString(javaTest, "import java.lang.reflect.Field;\nclass JavaReflectionTest {}\n")

        val ktRel = "enforcer/src/test/kotlin/KotlinReflectionTest.kt"
        val javaRel = "platform/src/test/java/JavaReflectionTest.java"
        val evaluation =
            TestReflectionRatchetPolicy.scanRepository(
                repositoryRoot = tempDir,
                allowlistLines = listOf(ktRel, javaRel, ktRel),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(emptyList<String>(), evaluation.unallowlisted)
        assertEquals(emptyList<String>(), evaluation.staleAllowlistEntries)
        assertEquals(listOf(ktRel), evaluation.duplicateAllowlistEntries)
    }
}
