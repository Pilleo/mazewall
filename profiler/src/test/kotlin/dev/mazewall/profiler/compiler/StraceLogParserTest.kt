package dev.mazewall.profiler.compiler
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.OpenFlagsEvidence
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.PathResolutionFailure
import dev.mazewall.profiler.api.ProfileObservation
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class StraceLogParserTest {
    @Test
    fun `quoted commas escapes and flag-looking path text cannot change the flags operand`() {
        val observation = StraceLogParser.parseLine(
            "123 openat(AT_FDCWD, \"/tmp/a, b\\\"O_WRONLY\\\\tail\", O_RDONLY|O_CLOEXEC) = 4",
        ) as ProfileObservation.Syscall

        assertEquals(listOf("/tmp/a, b\"O_WRONLY\\tail"), observation.paths)
        assertEquals(OpenFlagsEvidence.Complete(0x80000), observation.openFlagsEvidence)
        assertEquals(0x80000L, observation.openFlags)
    }

    @Test
    fun `openat parses numeric flags without inspecting pathname or result`() {
        val observation = StraceLogParser.parseLine(
            "123 openat(AT_FDCWD, \"/tmp/O_TRUNC 0x41\", 0x80041) = 4",
        ) as ProfileObservation.Syscall

        assertEquals(OpenFlagsEvidence.Complete(0x80041), observation.openFlagsEvidence)
    }

    @Test
    fun `openat2 parses only flags field and reports unknown symbolic flags`() {
        val observation = StraceLogParser.parseLine(
            "123 openat2(AT_FDCWD, \"/tmp/O_CREAT\", {flags=O_RDONLY|O_FUTURE, mode=O_TRUNC, resolve=0}, 24) = 4",
        ) as ProfileObservation.Syscall

        assertEquals(
            OpenFlagsEvidence.Incomplete(0, setOf("O_FUTURE")),
            observation.openFlagsEvidence,
        )
        assertEquals(null, observation.openFlags)
    }

    @Test
    fun `openat2 missing open how structure or flags retains explicit incomplete evidence`() {
        val lines = listOf(
            "123 openat2(AT_FDCWD, \"/tmp/missing-how\") = -1 EFAULT",
            "123 openat2(AT_FDCWD, \"/tmp/null-how\", NULL, 24) = -1 EFAULT",
            "123 openat2(AT_FDCWD, \"/tmp/missing-flags\", {mode=0, resolve=0}, 24) = 4",
            "123 openat2(AT_FDCWD, \"/tmp/empty-flags\", {flags=, mode=0}, 24) = 4",
        )

        for (line in lines) {
            val observation = StraceLogParser.parseLine(line) as ProfileObservation.Syscall
            assertEquals(
                OpenFlagsEvidence.Incomplete(0, setOf("open_how.flags")),
                observation.openFlagsEvidence,
                line,
            )
            assertEquals(null, observation.openFlags, line)
        }
    }

    @Test
    fun `incomplete open flags are rejected instead of compiled as numeric zero`() {
        val observation = StraceLogParser.parseLine(
            "123 open(\"/tmp/write-target\", O_WRONLY|O_FUTURE) = 4",
        ) as ProfileObservation.Syscall

        assertFailsWith<IllegalArgumentException> {
            BobCompiler.compileObservations(listOf(observation))
        }
    }

    @Test
    fun `octal bytes use filesystem encoding and C control escapes`() {
        val observation = StraceLogParser.parseLine(
            """123 open("/tmp/caf\303\251\b", O_RDONLY) = 4""",
        ) as ProfileObservation.Syscall

        assertEquals(listOf("/tmp/café\b"), observation.paths)
    }

    @Test
    fun `truncated quoted pathname is incomplete instead of an accepted prefix`() {
        val observation = StraceLogParser.parseLine(
            """123 open("/prefix"..., O_RDONLY) = 4""",
        ) as ProfileObservation.Syscall

        assertEquals(emptyList(), observation.paths)
        val resolution = assertIs<PathResolution.Failed>(observation.pathResolution)
        assertEquals(PathResolutionFailure.Reason.Truncated, resolution.failures.single().reason)
    }

    @Test
    fun `undecodable pathname bytes are incomplete`() {
        val observation = StraceLogParser.parseLine(
            """123 open("/tmp/\377", O_RDONLY) = 4""",
        ) as ProfileObservation.Syscall

        assertEquals(emptyList(), observation.paths)
        val resolution = assertIs<PathResolution.Failed>(observation.pathResolution)
        assertEquals(PathResolutionFailure.Reason.Truncated, resolution.failures.single().reason)
        assertTrue(
            resolution.failures
            .single()
            .detail
            .contains("undecodable"),
        )
    }

    @Test
    fun `flag names inside pathnames do not suppress observed reads`() {
        val observation = StraceLogParser.parseLine("123 open(\"/data/O_PATH\", O_RDONLY) = 4") as ProfileObservation.Syscall
        assertEquals(0L, observation.openFlags)
        assertEquals(setOf("/data/O_PATH"), BobCompiler.compileObservations(listOf(observation)).opens)
    }

    @Test
    fun `O_PATH observations do not grant content access`() {
        for (line in listOf(
            "123 open(\"/secret\", O_PATH|O_CLOEXEC) = 4",
            "123 openat(AT_FDCWD, \"/secret\", O_PATH) = 4",
            "123 openat2(AT_FDCWD, \"/secret\", {flags=O_PATH, resolve=0}, 24) = 4",
        )) {
            val observation = StraceLogParser.parseLine(line) as ProfileObservation.Syscall
            assertEquals(0x00200000L, requireNotNull(observation.openFlags) and 0x00200000L)
            val bob = BobCompiler.compileObservations(listOf(observation))
            assertEquals(emptySet(), bob.opens)
            assertEquals(emptySet(), bob.fsWritePaths)
        }
    }

    @Test
    fun `bind parses sa_family prefix instead of matching substring inside sun_path`() {
        val unixWithNetlinkPath =
            StraceLogParser.parseLine(
                """123 bind(3, {sa_family=AF_UNIX, sun_path="/tmp/AF_NETLINK.sock"}, 24) = 0""",
            ) as ProfileObservation.Syscall
        assertEquals(ObservedBindKind.UNIX, unixWithNetlinkPath.bindKind)

        val local =
            StraceLogParser.parseLine(
                """123 bind(3, {sa_family=AF_LOCAL, sun_path="/tmp/local.sock"}, 18) = 0""",
            ) as ProfileObservation.Syscall
        assertEquals(ObservedBindKind.UNIX, local.bindKind)

        val netlink =
            StraceLogParser.parseLine(
                """123 bind(3, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12) = 0""",
            ) as ProfileObservation.Syscall
        assertEquals(ObservedBindKind.NETLINK, netlink.bindKind)

        val inet =
            StraceLogParser.parseLine(
                """123 bind(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("127.0.0.1")}, 16) = 0""",
            ) as ProfileObservation.Syscall
        assertEquals(ObservedBindKind.INET_OTHER, inet.bindKind)

        val inet6 =
            StraceLogParser.parseLine(
                """123 bind(3, {sa_family=AF_INET6, sin6_port=htons(80)}, 28) = 0""",
            ) as ProfileObservation.Syscall
        assertEquals(ObservedBindKind.INET_OTHER, inet6.bindKind)

        val unresolved =
            StraceLogParser.parseLine(
                """123 bind(3, 0x7fff1234, 16) = -1 EFAULT""",
            ) as ProfileObservation.Syscall
        assertEquals(ObservedBindKind.UNRESOLVED, unresolved.bindKind)
    }

    data class PathExtractionCase(
        val label: String,
        val line: String,
        val expectedName: String,
        val expectedPaths: List<String>,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("pathExtractionCases")
    fun `extracts expected paths from syscall trace lines`(case: PathExtractionCase) {
        val result = StraceLogParser.parseLine(case.line)

        val syscall = assertIs<ProfileObservation.Syscall>(result)
        assertEquals(case.expectedName, syscall.name)
        assertEquals(case.expectedPaths, syscall.paths)
    }

    @Test
    fun `parseWithStats counts unfinished lines as dropped records and ignores non-syscall markers`() {
        val log = """
            +++ exited with 0 +++
            --- SIGCHLD {si_signo=SIGCHLD} ---
            12345 openat(AT_FDCWD, "/tmp/a", O_RDONLY) = 3
            12345 openat(AT_FDCWD, "/tmp/b", O_RDONLY <unfinished ...>
            12345 <... openat resumed> ) = 4
            12345 invalid_syntax_without_parens
        """.trimIndent()

        val result = StraceLogParser.parseWithStats(log)
        assertEquals(1, result.observations.size)
        assertEquals(listOf("/tmp/a"), result.observations[0].paths)
        assertEquals(2, result.droppedRecords)
    }

    @Test
    fun `connect line with out-of-range port is dropped without throwing`() {
        val parsed = assertIs<ProfileObservation.Syscall>(
            StraceLogParser.parseLine("123 connect(3, {sa_family=AF_INET, sin_port=htons(99999999999), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0"),
        )
        assertEquals("CONNECT", parsed.name)
    }

    companion object {
        @JvmStatic
        fun pathExtractionCases(): Stream<PathExtractionCase> =
            Stream.of(
            PathExtractionCase(
                label = "execve only extracts first path",
                line = "12345 execve(\"/usr/bin/bash\", [\"bash\", \"-c\", \"echo hello\"], 0x7ffd42a3b4d0 /* 84 vars */) = 0",
                expectedName = "EXECVE",
                expectedPaths = listOf("/usr/bin/bash"),
            ),
            PathExtractionCase(
                label = "readlink buffer is ignored",
                line = "12345 readlink(\"/proc/self/exe\", \"buffer\", 1024) = 15",
                expectedName = "READLINK",
                expectedPaths = listOf("/proc/self/exe"),
            ),
            PathExtractionCase(
                label = "symlinkat extracts both operands",
                line = "12345 symlinkat(\"/source\", AT_FDCWD, \"/target\") = 0",
                expectedName = "SYMLINKAT",
                expectedPaths = listOf("/source", "/target"),
            ),
            PathExtractionCase(
                label = "linkat extracts both operands",
                line = "12345 linkat(AT_FDCWD, \"/source\", AT_FDCWD, \"/target\", 0) = 0",
                expectedName = "LINKAT",
                expectedPaths = listOf("/source", "/target"),
            ),
            PathExtractionCase(
                label = "renameat extracts both operands",
                line = "12345 renameat(AT_FDCWD, \"/old\", AT_FDCWD, \"/new\") = 0",
                expectedName = "RENAMEAT",
                expectedPaths = listOf("/old", "/new"),
            ),
            PathExtractionCase(
                label = "renameat2 extracts both operands",
                line = "12345 renameat2(AT_FDCWD, \"/old\", AT_FDCWD, \"/new\", 0) = 0",
                expectedName = "RENAMEAT2",
                expectedPaths = listOf("/old", "/new"),
            ),
            PathExtractionCase(
                label = "link extracts both operands",
                line = "12345 link(\"/source\", \"/target\") = 0",
                expectedName = "LINK",
                expectedPaths = listOf("/source", "/target"),
            ),
            PathExtractionCase(
                label = "symlink extracts both operands",
                line = "12345 symlink(\"/source\", \"/target\") = 0",
                expectedName = "SYMLINK",
                expectedPaths = listOf("/source", "/target"),
            ),
            PathExtractionCase(
                label = "rename extracts both operands",
                line = "12345 rename(\"/old\", \"/new\") = 0",
                expectedName = "RENAME",
                expectedPaths = listOf("/old", "/new"),
            ),
            PathExtractionCase(
                label = "open extracts first path",
                line = "12345 open(\"/etc/passwd\", O_RDONLY) = 3",
                expectedName = "OPEN",
                expectedPaths = listOf("/etc/passwd"),
            ),
            PathExtractionCase(
                label = "openat extracts first path",
                line = "12345 openat(AT_FDCWD, \"/etc/passwd\", O_RDONLY) = 3",
                expectedName = "OPENAT",
                expectedPaths = listOf("/etc/passwd"),
            ),
            PathExtractionCase(
                label = "rename with single quoted string extracts first path",
                line = "12345 rename(\"/old\", 0x7ffd42a3b4d0) = 0",
                expectedName = "RENAME",
                expectedPaths = listOf("/old"),
            ),
            PathExtractionCase(
                label = "linkat with single quoted string extracts first path",
                line = "12345 linkat(AT_FDCWD, \"/source\", AT_FDCWD, 0x7ffd42a3b4d0) = 0",
                expectedName = "LINKAT",
                expectedPaths = listOf("/source"),
            ),
        )
    }
}
