package io.mazewall.profiler.iterative
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.platform.engine.*
import io.mazewall.platform.syscall.*
import io.mazewall.profiler.api.*
import io.mazewall.profiler.api.ObservationConstructorContract
import io.mazewall.profiler.internal.engine.SyscallEventConstructorContract
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.io.IOException
import java.util.stream.Stream

class IterativeProfilerParsingTest {
    @AfterEach
    fun teardown() {
        IterativeProfiler.resetToDefaults()
    }

    private fun extractViolationPath(t: Throwable): String? = IterativeProfiler.extractViolationPath(t)

    private fun extractViolationPath(
        t: Throwable,
        policy: Policy<*, Uncompiled>,
    ): String? = IterativeProfiler.extractViolationPath(t, policy)

    data class ViolationPathCase(
        val label: String,
        val message: String,
        val expectedPath: String,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("standardViolationPathCases")
    fun `extractViolationPath parses standard error formats`(case: ViolationPathCase) {
        val result = extractViolationPath(IOException(case.message))
        assertEquals(case.expectedPath, result)
    }

    @Test
    fun `test extractViolationPath with policy specific custom phrase`() {
        val policy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .customViolationPhrase("Blocked by sandbox")
            .build()
        val t = IOException("/tmp/custom-file Blocked by sandbox")
        val result = extractViolationPath(t, policy)
        assertEquals("/tmp/custom-file", result)
    }

    @Test
    fun `test extractViolationPath with global registered phrase`() {
        IterativeProfiler.registerPhrase("Access restricted by admin")
        val t = IOException("/tmp/another-file Access restricted by admin")
        val result = extractViolationPath(t)
        assertEquals("/tmp/another-file", result)
    }

    @Test
    fun `test extractViolationPath with policy specific custom regex`() {
        val policy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .customViolationRegex(Regex("""restricted: \d+"""))
            .build()
        val t = IOException("/tmp/regex-file restricted: 999")
        val result = extractViolationPath(t, policy)
        assertEquals("/tmp/regex-file", result)
    }

    companion object {
        @JvmStatic
        fun standardViolationPathCases(): Stream<ViolationPathCase> {
            val relativePath = "build/tmp/custom relative path with spaces.txt"
            val normalizedRelative = java.nio.file.Paths
                .get(relativePath)
                .toAbsolutePath()
                .normalize()
                .toString()
            return Stream.of(
                ViolationPathCase(
                    label = "absolute path containing spaces",
                    message = "/var/log/my file.txt (Permission denied)",
                    expectedPath = "/var/log/my file.txt",
                ),
                ViolationPathCase(
                    label = "multiple spaces",
                    message = "/var/log/my very long file name with spaces.txt (Permission denied)",
                    expectedPath = "/var/log/my very long file name with spaces.txt",
                ),
                ViolationPathCase(
                    label = "relative path containing spaces",
                    message = "$relativePath (Permission denied)",
                    expectedPath = normalizedRelative,
                ),
                ViolationPathCase(
                    label = "single quotes around path",
                    message = "Cannot open '/var/log/my file.txt' (Permission denied)",
                    expectedPath = "/var/log/my file.txt",
                ),
                ViolationPathCase(
                    label = "double quotes around path",
                    message = "Cannot open \"/var/log/my file.txt\" (Permission denied)",
                    expectedPath = "/var/log/my file.txt",
                ),
                ViolationPathCase(
                    label = "colon and path with spaces",
                    message = "An error occurred: /var/log/my file.txt (Permission denied)",
                    expectedPath = "/var/log/my file.txt",
                ),
                ViolationPathCase(
                    label = "preceding path in message",
                    message = "Exception in /app/bin/runner: /var/log/my file.txt (Permission denied)",
                    expectedPath = "/var/log/my file.txt",
                ),
            )
        }
    }
}
