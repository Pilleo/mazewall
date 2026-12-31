package dev.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class VerifyPackageTopologyTest {
    @Test
    fun `disjoint non-retired packages pass without violations`() {
        val sources =
            mapOf(
                ":platform" to listOf(PackageSourceEntry("platform/Foo.kt", "package dev.mazewall.platform.syscall\nclass Foo\n")),
                ":enforcer" to listOf(PackageSourceEntry("enforcer/Bar.kt", "package dev.mazewall.enforcer.api\nclass Bar\n")),
            )
        assertEquals(emptyList<String>(), PackageTopologyPolicy.findViolations(sources))
    }

    @Test
    fun `retired packages, java keyword segments, and split packages fail`() {
        val sources =
            mapOf(
                ":platform" to
                    listOf(
                        PackageSourceEntry("platform/Flat.kt", "package dev.mazewall.core\nclass Flat\n"),
                        PackageSourceEntry("platform/Shared.kt", "package dev.mazewall.shared.api\nclass A\n"),
                    ),
                ":enforcer" to
                    listOf(
                        PackageSourceEntry("enforcer/Shared.kt", "package dev.mazewall.shared.api\nclass B\n"),
                        PackageSourceEntry("enforcer/Kw.kt", "package dev.mazewall.int.true._\nclass Kw\n"),
                    ),
            )
        val violations = PackageTopologyPolicy.findViolations(sources)
        assertTrue(violations.any { "platform/Flat.kt declares retired package dev.mazewall.core" == it })
        assertTrue(violations.any { "Split package 'dev.mazewall.shared.api' across published modules [:enforcer, :platform]" == it })
        assertTrue(violations.any { "containing Java keyword(s): [int, true, _]" in it })
    }

    @Test
    fun `scanRepository walks kt and java files, skips module-info and missing roots`(
        @TempDir tempDir: Path,
    ) {
        val platformKt = tempDir.resolve("platform/src/main/kotlin/dev/mazewall/platform")
        val enforcerJava = tempDir.resolve("enforcer/src/main/java/dev/mazewall/enforcer")
        Files.createDirectories(platformKt)
        Files.createDirectories(enforcerJava)
        Files.writeString(platformKt.resolve("Good.kt"), "package dev.mazewall.platform.api\nclass Good\n")
        Files.writeString(platformKt.resolve("NoPkg.kt"), "// header only\n")
        Files.writeString(enforcerJava.resolve("module-info.java"), "module dev.mazewall.enforcer {}\n")
        Files.writeString(enforcerJava.resolve("Ok.java"), "package dev.mazewall.enforcer.api;\nclass Ok {}\n")

        assertEquals(emptyList<String>(), PackageTopologyPolicy.scanRepository(tempDir))

        Files.writeString(platformKt.resolve("Dup.kt"), "package dev.mazewall.enforcer.api\nclass Dup\n")
        val violations = PackageTopologyPolicy.scanRepository(tempDir)
        assertEquals(
            listOf("Split package 'dev.mazewall.enforcer.api' across published modules [:enforcer, :platform]"),
            violations,
        )
    }
}
