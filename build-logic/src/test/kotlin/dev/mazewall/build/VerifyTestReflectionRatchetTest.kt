package dev.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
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
        assertFalse(evaluation.hasExpansionViolations)
        assertFalse(evaluation.missingMaxTotalSites)
        assertEquals(null, evaluation.exceededMaxTotalSites)
        assertEquals(null, evaluation.staleMaxTotalSites)
        assertEquals(emptyList<TestReflectionRatchetPolicy.SiteCountEntry>(), evaluation.unallowlisted)
        assertEquals(emptyList<TestReflectionRatchetPolicy.SiteCountEntry>(), evaluation.increased)
        assertEquals(emptyList<TestReflectionRatchetPolicy.SiteCountEntry>(), evaluation.stale)
        assertEquals(emptyList<String>(), evaluation.duplicateAllowlistEntries)
        assertEquals(emptyList<String>(), evaluation.malformedAllowlistEntries)
    }

    @Test
    fun `exact site counts with comments and blank lines pass`() {
        val path = "enforcer/src/test/kotlin/AllowedTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath =
                    mapOf(
                        path to "import java.lang.reflect.Method\nval f = Foo::class.java.getDeclaredField(\"bar\")\nclass AllowedTest\n",
                        "enforcer/src/test/kotlin/CleanTest.kt" to "class CleanTest\n",
                    ),
                allowlistLines = listOf("# comment", "", "# max_total_sites = 2", "  $path = 2  "),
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
        assertEquals(listOf(wildcardFile, qualifiedFile), evaluation.unallowlisted.map { it.path })
        val formatted = evaluation.formatMessage()
        assertTrue(wildcardFile in formatted)
        assertTrue(qualifiedFile in formatted)
    }

    @Test
    fun `increased site count fails with actual and allowed counts`() {
        val path = "enforcer/src/test/kotlin/AllowedTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath =
                    mapOf(
                        path to "f.isAccessible = true\ng.setAccessible(true)\n",
                    ),
                allowlistLines = listOf("# max_total_sites = 1", "$path = 1"),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(listOf(TestReflectionRatchetPolicy.SiteCountEntry(path, actualCount = 2, allowedCount = 1)), evaluation.increased)
        assertTrue(path in evaluation.formatMessage())
    }

    @Test
    fun `decreased or zero-count stale allowlist entries fail with stale path`() {
        val decreasedPath = "enforcer/src/test/kotlin/ReducedTest.kt"
        val cleanedPath = "enforcer/src/test/kotlin/CleanedUpTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath =
                    mapOf(
                        decreasedPath to "f.isAccessible = true\n",
                        cleanedPath to "class CleanedUpTest\n",
                    ),
                allowlistLines =
                    listOf(
                        "# max_total_sites = 6",
                        "$decreasedPath = 2",
                        "$cleanedPath = 1",
                        "enforcer/src/test/kotlin/DeletedTest.kt = 3",
                    ),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(
            listOf(
                cleanedPath,
                "enforcer/src/test/kotlin/DeletedTest.kt",
                decreasedPath,
            ),
            evaluation.stale.map { it.path },
        )
        assertTrue(decreasedPath in evaluation.formatMessage())
        assertTrue(cleanedPath in evaluation.formatMessage())
    }

    @Test
    fun `malformed or duplicate allowlist lines fail`() {
        val path = "enforcer/src/test/kotlin/AllowedTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath = mapOf(path to "f.isAccessible = true\n"),
                allowlistLines = listOf("# max_total_sites = 1", "$path = 1", "$path = 1", "missingCount", "$path = 0"),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(listOf(path), evaluation.duplicateAllowlistEntries)
        assertEquals(listOf("missingCount", "$path = 0"), evaluation.malformedAllowlistEntries)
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
                allowlistLines = listOf("# max_total_sites = 2", "$ktRel = 1", "$javaRel = 1", "$ktRel = 1"),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(emptyList<TestReflectionRatchetPolicy.SiteCountEntry>(), evaluation.unallowlisted)
        assertEquals(emptyList<TestReflectionRatchetPolicy.SiteCountEntry>(), evaluation.stale)
        assertEquals(listOf(ktRel), evaluation.duplicateAllowlistEntries)
    }

    @Test
    fun `all reflection patterns including kotlin declared properties trySetAccessible and MethodHandles are caught`() {
        val files =
            mapOf(
                "enforcer/src/test/kotlin/DeclaredFieldTest.kt" to "val f = Foo::class.java.getDeclaredField(\"bar\")\n",
                "enforcer/src/test/kotlin/DeclaredPropTest.kt" to "val f = Foo::class.java.declaredFields\n",
                "enforcer/src/test/kotlin/DeclaredClassesTest.kt" to "val c = Foo::class.java.declaredClasses\n",
                "enforcer/src/test/kotlin/TryAccessibleTest.kt" to "f.trySetAccessible()\n",
                "enforcer/src/test/java/SetAccessibleTest.java" to "f.setAccessible(true);\n",
                "platform/src/test/kotlin/LookupTest.kt" to "val l = MethodHandles.lookup()\n",
                "portals/codegen/src/test/kotlin/KotlinReflectTest.kt" to "import kotlin.reflect.full.memberProperties\n",
            )
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath = files,
                allowlistLines = emptyList(),
            )
        assertTrue(evaluation.hasViolations)
        assertEquals(files.keys.sorted(), evaluation.unallowlisted.map { it.path })
    }

    @Test
    fun `shrinkAllowlist shrinks reductions and refuses on increased site counts`(
        @TempDir tempDir: Path,
    ) {
        val ktFile = tempDir.resolve("enforcer/src/test/kotlin/SampleTest.kt")
        val allowlist = tempDir.resolve("config/detekt/test-reflection-allowlist.txt")
        Files.createDirectories(ktFile.parent)
        Files.createDirectories(allowlist.parent)
        Files.writeString(ktFile, "f.isAccessible = true\n")
        Files.writeString(
            allowlist,
            "# Header comment\n# max_total_sites = 4\n\nenforcer/src/test/kotlin/SampleTest.kt = 3\nenforcer/src/test/kotlin/RemovedTest.kt = 1\n",
        )

        val shrunk =
            TestReflectionRatchetPolicy.shrinkAllowlist(
                repositoryRoot = tempDir,
                testRelativeRoots = listOf("enforcer/src/test/kotlin"),
                allowlistFile = allowlist,
            )
        assertEquals(2, shrunk.entries.size)
        assertEquals(4, shrunk.previousMaxTotalSites)
        assertEquals(1, shrunk.updatedMaxTotalSites)
        assertEquals(
            "# Header comment\n# max_total_sites = 1\n\nenforcer/src/test/kotlin/SampleTest.kt = 1\n",
            Files.readString(allowlist),
        )

        Files.writeString(ktFile, "f.isAccessible = true\ng.isAccessible = true\n")
        assertThrows(IllegalStateException::class.java) {
            TestReflectionRatchetPolicy.shrinkAllowlist(
                repositoryRoot = tempDir,
                testRelativeRoots = listOf("enforcer/src/test/kotlin"),
                allowlistFile = allowlist,
            )
        }
    }

    @Test
    fun `clean tree with explicit zero max_total_sites passes`() {
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath = mapOf("enforcer/src/test/kotlin/CleanTest.kt" to "class CleanTest\n"),
                allowlistLines = listOf("# Header", "# max_total_sites = 0"),
            )
        assertFalse(evaluation.hasViolations)
        assertFalse(evaluation.hasExpansionViolations)
        assertFalse(evaluation.missingMaxTotalSites)
    }

    @Test
    fun `missing max_total_sites fails closed when allowlist or reflection usages exist`() {
        val path = "enforcer/src/test/kotlin/AllowedTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath = mapOf(path to "f.isAccessible = true\n"),
                allowlistLines = listOf("$path = 1"),
            )
        assertTrue(evaluation.missingMaxTotalSites)
        assertTrue(evaluation.hasExpansionViolations)
        assertTrue(evaluation.hasViolations)
        assertTrue(TestReflectionRatchetPolicy.MAX_TOTAL_SITES_PREFIX in evaluation.formatMessage())
    }

    @Test
    fun `exceeded max_total_sites fails when actual or allowed total exceeds ceiling`() {
        val first = "enforcer/src/test/kotlin/FirstTest.kt"
        val second = "enforcer/src/test/kotlin/SecondTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath =
                    mapOf(
                        first to "f.isAccessible = true\n",
                        second to "g.isAccessible = true\n",
                    ),
                allowlistLines = listOf("# max_total_sites = 1", "$first = 1", "$second = 1"),
            )
        assertEquals(TestReflectionRatchetPolicy.TotalSiteBudget(actualTotal = 2, allowedTotal = 2, maxTotal = 1), evaluation.exceededMaxTotalSites)
        assertTrue(evaluation.hasExpansionViolations)
        assertTrue(evaluation.hasViolations)
        assertTrue("exceed" in evaluation.formatMessage())
    }

    @Test
    fun `stale max_total_sites fails until shrunk and shrinkAllowlist updates ceiling down to zero`(
        @TempDir tempDir: Path,
    ) {
        val ktFile = tempDir.resolve("enforcer/src/test/kotlin/SampleTest.kt")
        val allowlist = tempDir.resolve("config/detekt/test-reflection-allowlist.txt")
        Files.createDirectories(ktFile.parent)
        Files.createDirectories(allowlist.parent)
        Files.writeString(ktFile, "f.isAccessible = true\n")
        Files.writeString(allowlist, "# Header\n# max_total_sites = 3\nenforcer/src/test/kotlin/SampleTest.kt = 1\n")

        val staleCeilingOnly =
            TestReflectionRatchetPolicy.scanRepository(
                repositoryRoot = tempDir,
                testRelativeRoots = listOf("enforcer/src/test/kotlin"),
                allowlistLines = Files.readAllLines(allowlist),
            )
        assertFalse(staleCeilingOnly.hasExpansionViolations)
        assertTrue(staleCeilingOnly.hasViolations)
        assertEquals(TestReflectionRatchetPolicy.TotalSiteBudget(actualTotal = 1, allowedTotal = 1, maxTotal = 3), staleCeilingOnly.staleMaxTotalSites)
        assertTrue("Stale '${TestReflectionRatchetPolicy.MAX_TOTAL_SITES_PREFIX}'" in staleCeilingOnly.formatMessage())

        val firstShrink =
            TestReflectionRatchetPolicy.shrinkAllowlist(
                repositoryRoot = tempDir,
                testRelativeRoots = listOf("enforcer/src/test/kotlin"),
                allowlistFile = allowlist,
            )
        assertEquals(emptyList<TestReflectionRatchetPolicy.SiteCountEntry>(), firstShrink.entries)
        assertEquals(3, firstShrink.previousMaxTotalSites)
        assertEquals(1, firstShrink.updatedMaxTotalSites)
        assertEquals("# Header\n# max_total_sites = 1\nenforcer/src/test/kotlin/SampleTest.kt = 1\n", Files.readString(allowlist))

        val idempotentShrink =
            TestReflectionRatchetPolicy.shrinkAllowlist(
                repositoryRoot = tempDir,
                testRelativeRoots = listOf("enforcer/src/test/kotlin"),
                allowlistFile = allowlist,
            )
        assertEquals(null, idempotentShrink.updatedMaxTotalSites)

        Files.writeString(ktFile, "class SampleTest\n")
        val zeroShrink =
            TestReflectionRatchetPolicy.shrinkAllowlist(
                repositoryRoot = tempDir,
                testRelativeRoots = listOf("enforcer/src/test/kotlin"),
                allowlistFile = allowlist,
            )
        assertEquals(1, zeroShrink.entries.size)
        assertEquals(1, zeroShrink.previousMaxTotalSites)
        assertEquals(0, zeroShrink.updatedMaxTotalSites)
        assertEquals("# Header\n# max_total_sites = 0\n", Files.readString(allowlist))
    }

    @Test
    fun `malformed or duplicate max_total_sites fails`() {
        val path = "enforcer/src/test/kotlin/AllowedTest.kt"
        val evaluation =
            TestReflectionRatchetPolicy.evaluate(
                filesByRelativePath = mapOf(path to "f.isAccessible = true\n"),
                allowlistLines =
                    listOf(
                        "# max_total_sites",
                        "# max_total_sites = -1",
                        "# max_total_sites = abc",
                        "# max_total_sites = 1",
                        "# max_total_sites = 1",
                        "$path = 1",
                    ),
            )
        assertTrue(evaluation.hasExpansionViolations)
        assertFalse(evaluation.missingMaxTotalSites)
        assertEquals(listOf(TestReflectionRatchetPolicy.MAX_TOTAL_SITES_PREFIX), evaluation.duplicateAllowlistEntries)
        assertEquals(listOf("# max_total_sites", "# max_total_sites = -1", "# max_total_sites = abc"), evaluation.malformedAllowlistEntries)
    }

    @Test
    fun `counts multiline MethodHandles calls and monitors sbob and tools-ci roots`() {
        val sample =
            """
            val l = java.lang.invoke.MethodHandles
                .lookup()
            """.trimIndent()
        assertEquals(1, TestReflectionRatchetPolicy.countReflectionReferences(sample))
        assertTrue("sbob/core/src/test/kotlin" in TestReflectionRatchetPolicy.CORE_TEST_ROOTS)
        assertTrue("sbob/agent/src/integrationTest/kotlin" in TestReflectionRatchetPolicy.CORE_TEST_ROOTS)
        assertTrue("sbob/spring-boot/src/test/kotlin" in TestReflectionRatchetPolicy.CORE_TEST_ROOTS)
        assertTrue("sbob/spring-boot/src/integrationTest/kotlin" in TestReflectionRatchetPolicy.CORE_TEST_ROOTS)
        assertTrue("tools/ci/src/test/kotlin" in TestReflectionRatchetPolicy.CORE_TEST_ROOTS)
    }
}
