package dev.mazewall.enforcer.supervisor

import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Guards source-list parity between CMake's MAZEWALL_LIVE_CORE_SOURCES and compileConfinedLiveStackNative. */
internal class ConfinedLiveStackNativeParityTest {
    @Test
    fun `enforcer confined native core sources match enforcer native CMakeLists`() {
        val root = Path.of("..").toRealPath()
        val cmake = Files.readString(root.resolve("enforcer/native/CMakeLists.txt"))
        val gradle = Files.readString(root.resolve("enforcer/build.gradle.kts"))

        val cmakeMatch =
            Regex("""set\(MAZEWALL_LIVE_CORE_SOURCES\s+([^)]+)\)""")
                .find(cmake)
        assertTrue(cmakeMatch != null, "MAZEWALL_LIVE_CORE_SOURCES not found in enforcer/native/CMakeLists.txt")
        val cmakeSources =
            cmakeMatch.groupValues[1]
                .trim()
                .split(Regex("""\s+"""))
                .filter(String::isNotBlank)

        val gradleMatch =
            Regex("""val confinedNativeCoreSources =\s*listOf\(([^)]+)\)""")
                .find(gradle)
        assertTrue(gradleMatch != null, "confinedNativeCoreSources not found in enforcer/build.gradle.kts")
        val gradleSources =
            Regex(""""(src/[^"]+\.cpp)"""")
                .findAll(gradleMatch.groupValues[1])
                .map { it.groupValues[1] }
                .toList()

        assertEquals(cmakeSources, gradleSources, "confinedNativeCoreSources must match MAZEWALL_LIVE_CORE_SOURCES")
    }
}
