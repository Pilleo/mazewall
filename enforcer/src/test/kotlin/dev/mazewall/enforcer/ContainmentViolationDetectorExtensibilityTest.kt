package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.ContainmentViolationDetector
import dev.mazewall.enforcer.api.ContainmentViolationEvidence
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.ViolationMatcher
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.ServiceConfigurationError
import java.util.regex.Pattern
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ContainmentViolationDetectorExtensibilityTest {
    @Test
    fun `can build immutable detector with custom matcher`() {
        val customException = IOException("Custom blocked phrase")
        assertFalse(ContainmentViolationDetector.isViolation(customException))

        val detector =
            ContainmentViolationDetector
                .builder()
                .addMatcher { t -> t.message?.contains("Custom blocked phrase") == true }
                .build()

        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, detector.diagnose(customException)?.evidence)
        assertFalse(ContainmentViolationDetector.isViolation(customException))
    }

    @Test
    fun `can build immutable detector with custom phrase`() {
        val customException = IOException("This action was blocked by sandbox engine")
        val detector =
            ContainmentViolationDetector
                .builder()
                .addPhrase("blocked by sandbox engine")
                .build()

        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, detector.diagnose(customException)?.evidence)
        assertFalse(detector.isViolation(IOException("This action was blocked by sandbox enginely")))
    }

    @Test
    fun `can build immutable detector with custom pattern`() {
        val customException = IOException("Access restricted: error 99")
        val detector =
            ContainmentViolationDetector
                .builder()
                .addPattern(Pattern.compile("""Access restricted: error \d+"""))
                .build()

        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, detector.diagnose(customException)?.evidence)
    }

    @Test
    fun `custom phrases and patterns are found in findViolationRangesList`() {
        val detector =
            ContainmentViolationDetector
                .builder()
                .useDefaults(false)
                .loadServices(false)
                .addPhrase("blocked by sandbox")
                .addPattern("""restricted: \d+""")
                .build()

        val msg = "Operation blocked by sandbox on path /tmp/foo, restricted: 42"
        val ranges = detector.findViolationRangesList(msg)

        assertEquals(2, ranges.size)
        assertEquals("blocked by sandbox", msg.substring(ranges[0]))
        assertEquals("restricted: 42", msg.substring(ranges[1]))
    }

    @Test
    fun `can configure custom phrases and patterns on independent detector`() {
        val detector =
            ContainmentViolationDetector
                .builder()
                .addPhrases(listOf("blocked by sandbox"))
                .addPatterns(listOf(Pattern.compile("""restricted: \d+""")))
                .useDefaults(false)
                .loadServices(false)
                .build()

        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, detector.diagnose(IOException("blocked by sandbox"))?.evidence)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, detector.diagnose(IOException("restricted: 123"))?.evidence)
        assertFalse(detector.isViolation(IOException("Permission denied")))
    }

    @Test
    fun `can configure custom phrases and regexes via Policy and PolicyBuilder`() {
        val policy =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .customViolationPhrase("blocked by sandbox")
                .customViolationRegex(Regex("""restricted: \d+"""))
                .build()

        assertTrue(policy.customViolationPhrases.contains("blocked by sandbox"))
        assertTrue(policy.customViolationRegexes.any { it.pattern == """restricted: \d+""" })
    }

    @Test
    fun `verify word boundary matching prevents false positives`() {
        assertFalse(
            ContainmentViolationDetector.isViolation(IOException("SomePermission deniedly")),
            "Word boundaries should prevent false positive for 'SomePermission deniedly'",
        )
        assertEquals(
            ContainmentViolationEvidence.JDK_PERMISSION_DENIAL,
            ContainmentViolationDetector.diagnose(IOException("Permission denied"))?.evidence,
        )
    }

    @Test
    fun `verify consolidated pattern matches various violation phrases`() {
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(IOException("Operation not permitted"))?.evidence)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(IOException("refusé"))?.evidence)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(IOException("verweigert"))?.evidence)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(IOException("negado"))?.evidence)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(IOException("Cannot run program \"ls\": error=13, Permission denied"))?.evidence)
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(IOException("Cannot run program \"foo\""))?.evidence)
    }

    @Test
    fun `verify findViolationRangesList skips generic prefixes but matches reasons`() {
        val msg = "Cannot run program \"ls\": error=13, Permission denied"
        val ranges = ContainmentViolationDetector.findViolationRangesList(msg)

        assertTrue(ranges.isNotEmpty(), "Should match at least one phrase")
        val matchedText = msg.substring(ranges.first())
        assertTrue(matchedText.contains("Permission denied", ignoreCase = true), "Should match 'Permission denied', got '$matchedText'")
        assertFalse(matchedText.contains("Cannot run", ignoreCase = true), "Should NOT match 'Cannot run'")
    }

    @Test
    fun `default detector automatically loads violation matchers via ServiceLoader`() {
        val spiException = IOException("This is a SPI_VIOLATION_TRIGGER_KEYWORD error!")
        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(spiException)?.evidence)
        assertFalse(ContainmentViolationDetector.isViolation(IOException("Unrelated message")))
    }

    @Test
    fun `fatal service matcher initialization is not swallowed`(
        @TempDir tempDir: Path,
    ) {
        val services = tempDir.resolve("META-INF/services")
        Files.createDirectories(services)
        Files.writeString(
            services.resolve("dev.mazewall.enforcer.api.ViolationMatcher"),
            "dev.mazewall.enforcer.TestFatalServiceViolationMatcher",
        )

        URLClassLoader(
            arrayOf(
                services.parent.parent
                .toUri()
                .toURL(),
            ),
            javaClass.classLoader,
        ).use { classLoader ->
            assertFailsWith<ServiceConfigurationError> {
                ContainmentViolationDetector
                    .builder()
                    .useDefaults(false)
                    .classLoader(classLoader)
                    .build()
            }
        }
    }

    @Test
    fun `can build independent detector with custom configuration`() {
        val customDetector =
            ContainmentViolationDetector
                .builder()
                .addMatcher(ViolationMatcher { t -> t.message?.contains("SPECIFIC_TEST_KEYWORD") == true })
                .useDefaults(false)
                .loadServices(false)
                .build()

        val customException = IOException("contains SPECIFIC_TEST_KEYWORD")
        val defaultException = IOException("Permission denied")

        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, customDetector.diagnose(customException)?.evidence)
        assertFalse(customDetector.isViolation(defaultException))

        assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, ContainmentViolationDetector.diagnose(defaultException)?.evidence)
        assertFalse(ContainmentViolationDetector.isViolation(customException))
    }
}
