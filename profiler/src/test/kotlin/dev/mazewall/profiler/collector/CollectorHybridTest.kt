package dev.mazewall.profiler.collector

import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.MazewallProfiler
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.ObservedSyscall
import dev.mazewall.profiler.api.OpenFlagsEvidence
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.PathResolutionFailure
import dev.mazewall.profiler.api.PathResolutionQuality
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.ProfileOptions
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.compiler.BobCompiler
import dev.mazewall.profiler.compiler.StraceLogParser
import org.junit.jupiter.api.Test
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CollectorHybridTest {
    @Test
    fun `collector merge retains distinct typed failures and reports mixed coverage`() {
        val correlation = ObservationCorrelation(1, Tid(7), 5)
        val denied = PathResolutionFailure(0, PathResolutionFailure.Reason.VmReadDenied, "Yama denied")
        val truncated = PathResolutionFailure(0, PathResolutionFailure.Reason.Truncated, "no NUL")
        val syscall = ProfileObservation.Syscall(correlation, ObservationSource.USER_NOTIF, "OPEN")
        val first = syscall.withPathResolution(PathResolution.Failed(listOf(denied)))
        val second = syscall.withPathResolution(PathResolution.Failed(listOf(truncated)))
        val merged = ObservationMerger.merge(listOf(CollectorDrain(listOf(first)), CollectorDrain(listOf(second, first))))
        assertEquals(2, merged.observations.size)
        val coverage = ProfilingCoverage.infer(
            ProfileStrategy.USER_NOTIF,
            "merged",
            false,
            merged.observations,
            StackAttribution.SKIPPED,
            merged.droppedEvents,
            merged.drainComplete,
            ProfileEnvironment("test", EbpfLoad.Denied("test")),
        )
        assertEquals(PathResolutionQuality.MIXED, coverage.pathResolution)
        assertEquals(listOf(denied, truncated), coverage.pathFailures)
    }

    @Test
    fun `collector keys preserve typed diagnostics on every observation variant`() {
        val correlation = ObservationCorrelation(1, Tid(7), 5)
        val reasons = listOf(PathResolutionFailure.Reason.VmReadDenied, PathResolutionFailure.Reason.Truncated)
        val observations = reasons.flatMap { reason ->
            val resolution = PathResolution.Failed(listOf(PathResolutionFailure(0, reason, "inspection")))
            listOf(
                ProfileObservation.Syscall(correlation, ObservationSource.USER_NOTIF, "OPEN").withPathResolution(resolution),
                ProfileObservation.IoUring(correlation, ObservationSource.EBPF, "OPENAT").withPathResolution(resolution),
                ProfileObservation.Connect(correlation, ObservationSource.EBPF, NetworkEndpoint("127.0.0.1", 80)).withPathResolution(resolution),
            )
        }
        val merged = ObservationMerger.merge(listOf(CollectorDrain(observations + observations)))
        assertEquals(6, merged.observations.size)
    }

    @Test
    fun `collector merge identity retains distinct typed open flags evidence`() {
        val correlation = ObservationCorrelation(1, Tid(7), 5)
        val observations = listOf("O_FUTURE_A", "O_FUTURE_B").map { symbol ->
            ProfileObservation.Syscall(
                correlation,
                ObservationSource.STRACE,
                "OPENAT2",
                paths = listOf("/tmp/target"),
                openFlagsEvidence = OpenFlagsEvidence.Incomplete(0, setOf(symbol)),
            )
        }

        val merged = ObservationMerger.merge(listOf(CollectorDrain(observations + observations)))

        assertEquals(observations, merged.observations)
    }

    @Test
    fun `ObservationMerger lets later source win and preserves distinct argv socket opener protocol and contextId`() {
        val corr = ObservationCorrelation(1, Tid(7), 5)
        val earlier = ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/tmp/a"), openFlags = 0L)
        val later = ProfileObservation.Syscall(corr, ObservationSource.EBPF, "OPENAT", paths = listOf("/tmp/a"), openFlags = 0L)
        val overwritten = ObservationMerger.merge(listOf(CollectorDrain(listOf(earlier)), CollectorDrain(listOf(later))))
        assertEquals(1, overwritten.observations.size)
        assertEquals(ObservationSource.EBPF, overwritten.observations.single().source)

        val exec1 =
            ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "EXECVE", paths = listOf("/bin/sh")).withProcessContext(ExecArgvResolution.Resolved(listOf("/bin/sh", "-c", "a")), null)
        val exec2 =
            ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "EXECVE", paths = listOf("/bin/sh")).withProcessContext(ExecArgvResolution.Resolved(listOf("/bin/sh", "-c", "b")), null)
        val sock1 = ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "SOCKET", args = listOf(2L, 1L, 0L))
        val sock2 = ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "SOCKET", args = listOf(2L, 2L, 0L))
        val open1 =
            ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/tmp/x"), openFlags = 0L).withProcessContext(ExecArgvResolution.NotApplicable, "/usr/bin/p1")
        val open2 =
            ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/tmp/x"), openFlags = 0L).withProcessContext(ExecArgvResolution.NotApplicable, "/usr/bin/p2")
        val conn1 = ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, NetworkEndpoint("10.0.0.1", 53)).withTransportProtocol(dev.mazewall.profiler.compiler.ObservedTransportProtocol.TCP)
        val conn2 = ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, NetworkEndpoint("10.0.0.1", 53)).withTransportProtocol(dev.mazewall.profiler.compiler.ObservedTransportProtocol.UDP)
        val all = listOf(exec1, exec2, sock1, sock2, open1, open2, conn1, conn2)
        val distinct = ObservationMerger.merge(listOf(CollectorDrain(all)))
        assertEquals(all.size, distinct.observations.size)
    }

    @Test
    fun `parser reads uring syscall and connect lines`() {
        val log = """
            # comment
            kind=uring tid=8 tgid=7 ktime=1 opcode=IORING_OP_OPENAT path=/tmp/a
            kind=syscall tid=8 name=io_uring_enter
            kind=connect tid=8 host=127.0.0.1 port=443
        """.trimIndent()
        val obs = EbpfEventParser.parse(log)
        assertEquals(3, obs.observations.size)
        assertEquals(0, obs.droppedLines)
        assertTrue(obs.observations[0] is ProfileObservation.IoUring)
        assertEquals("IO_URING_ENTER", (obs.observations[1] as ProfileObservation.Syscall).name)
        assertEquals(NetworkEndpoint("127.0.0.1", 443), (obs.observations[2] as ProfileObservation.Connect).endpoint)
    }

    @Test
    fun `parser keeps spaces inside quoted path values`() {
        val obs =
            EbpfEventParser.parseLine(
                """kind=syscall tid=3 name=OPENAT path="/tmp/My File" """,
            ) as ProfileObservation.Syscall
        assertEquals(listOf("/tmp/My File"), obs.paths)
    }

    @Test
    fun `malformed eBPF lines increment droppedLines`() {
        val parsed =
            EbpfEventParser.parse(
                """
                kind=uring tid=1 opcode=IORING_OP_OPENAT path=/tmp/a
                kind=garbage tid=1
                not-a-field-line
                """.trimIndent(),
            )
        assertEquals(1, parsed.observations.size)
        assertEquals(2, parsed.droppedLines)
    }

    @Test
    fun `malformed fields discard the whole eBPF observation`() {
        val write = "kind=uring tid=1 opcode=IORING_OP_WRITE"
        val parsed =
            EbpfEventParser.parse(
                listOf(
                    """$write path="/tmp/valid \"name\"\\"""",
                    """$write path="/tmp/unclosed""",
                    """$write path="/tmp/dangling\""",
                    """$write path="/tmp/junk"suffix""",
                    "$write path=/tmp/incomplete trailing",
                    "$write path=/tmp/malformed trailing next=value",
                    "# ignored",
                    "",
                ).joinToString("\n"),
            )

        assertEquals(5, parsed.droppedLines)
        assertEquals(1, parsed.observations.size)
        val behavior = BobCompiler.compileObservations(parsed.observations)
        assertEquals(setOf("/tmp/valid \"name\"\\"), behavior.fsWritePaths)
        assertEquals(emptySet(), behavior.opens)
    }

    @Test
    fun `merger prefers OBSERVED and deduplicates`() {
        val corr = ObservationCorrelation(1, Tid(1), 5)
        val uring = ProfileObservation.IoUring(corr, ObservationSource.EBPF, "OPENAT", listOf("/x"))
        val merged = ObservationMerger.merge(
            listOf(
                CollectorDrain(listOf(uring), ioUring = IoUringVisibility.UNSEEN),
                CollectorDrain(listOf(uring), droppedEvents = 2, ioUring = IoUringVisibility.OBSERVED),
            ),
        )
        assertEquals(1, merged.observations.size)
        assertEquals(2, merged.droppedEvents)
        assertEquals(IoUringVisibility.OBSERVED, merged.ioUring)
    }

    @Test
    fun `recorded eBPF log compiles through the session without live attach`() {
        val log = Files.createTempFile("ebpf", ".log")
        Files.writeString(log, "kind=uring tid=1 opcode=IORING_OP_OPENAT path=/tmp/sidecar\n")
        MazewallProfiler
            .open(
            ProfileOptions(strategy = ProfileStrategy.EBPF, ebpfEventLog = log),
        ).use { session ->
            val result = session.profile { "ok" }
            assertEquals("ok", result.value)
            assertTrue(result.behavior.opens.contains("/tmp/sidecar"))
            assertEquals(IoUringVisibility.OBSERVED, result.coverage.ioUring)
            // Recorded eBPF logs have drainComplete=false, so coverage is incomplete
            assertEquals(false, result.coverage.complete)
            assertFailsWith<IncompleteProfileException> { result.toPolicy() }
        }
    }

    @Test
    fun `live eBPF attach without a log fails closed`() {
        MazewallProfiler.open(ProfileOptions(strategy = ProfileStrategy.EBPF)).use { session ->
            assertFailsWith<IncompleteProfileException> {
                session.profile { "nope" }
            }
        }
    }

    @Test
    fun `strace collector compiles a recorded log and marks uring BLIND`() {
        val log = Files.createTempFile("strace", ".log")
        Files.writeString(
            log,
            """
            1 openat(AT_FDCWD, "/etc/hostname", O_RDONLY) = 3
            1 io_uring_enter(3, 1, 1, 0, NULL, 0) = 1
            """.trimIndent(),
        )
        val collector = StraceCollector(recordedLog = log)
        collector.start()
        val drain = collector.retireAfter { it.drain() }
        assertTrue(drain.observations.any { it.paths.contains("/etc/hostname") })
        assertEquals(IoUringVisibility.BLIND, drain.ioUring)
    }

    @Test
    fun `strace collector requires a source`() {
        assertFailsWith<IllegalArgumentException> {
            StraceCollector().start()
        }
    }

    @Test
    fun `strace collector reconstructs per-thread trace-ff logs without unfinished records`() {
        val logDir = Files.createTempDirectory("strace_ff_unit_")
        try {
            Files.writeString(
                logDir.resolve("trace.101"),
                """
                openat(AT_FDCWD, "/tmp/missing.txt", O_RDONLY) = -1 ENOENT (No such file or directory)

                +++ exited with 0 +++
                """.trimIndent(),
            )
            Files.writeString(
                logDir.resolve("trace.102"),
                """
                --- SIGCHLD {si_signo=SIGCHLD} ---
                openat(AT_FDCWD, "/etc/hostname", O_RDONLY) = 3
                """.trimIndent(),
            )
            Files.writeString(logDir.resolve("other.txt"), "openat(AT_FDCWD, \"/ignored\", O_RDONLY) = 4\n")

            val parsed = StraceCollector.parsePerThreadTraceLogs(logDir)
            assertEquals(0, parsed.droppedRecords)
            assertEquals(2, parsed.observations.size)
            assertEquals(listOf("/tmp/missing.txt"), parsed.observations[0].paths)
            assertEquals(Tid(101), parsed.observations[0].correlation.tid)
            assertEquals(listOf("/etc/hostname"), parsed.observations[1].paths)
            assertEquals(Tid(102), parsed.observations[1].correlation.tid)

            val cmd = StraceCollector.buildStraceCommand(logDir.resolve("trace"), "example.Workload")
            val filterIndex = cmd.indexOf("-e")
            assertTrue(filterIndex >= 0 && cmd[filterIndex + 1] == "trace=file,network,io_uring_setup,io_uring_enter,io_uring_register")

            val lowerUring =
                ProfileObservation.Syscall(
                    ObservationCorrelation(1, Tid(1)),
                    ObservationSource.STRACE,
                    "io_uring_setup",
                )
            assertTrue(StraceCollector.hasUringSyscall(lowerUring))
        } finally {
            Files.walk(logDir).use { walk ->
                for (path in walk.sorted(java.util.Comparator.reverseOrder())) {
                    Files.deleteIfExists(path)
                }
            }
        }
    }

    @Test
    fun `missing log file fails closed`() {
        val collector = EbpfCollector(
            EbpfLoad.Available,
            recordedLog = java.nio.file.Path
            .of("/no/such/ebpf.log"),
        )
        assertFailsWith<IncompleteProfileException> { collector.start() }
    }

    @Test
    fun `strace collector deletes temp dirs and files even when process termination throws`() {
        var createdLogDir: java.nio.file.Path? = null
        var createdOut: java.nio.file.Path? = null
        var createdErr: java.nio.file.Path? = null
        val started = ProcessBuilder("true").start()
        try {
            started.waitFor()
            val collector = StraceCollector()
            assertFailsWith<IllegalStateException> {
                collector.executeTraceSession(
                    terminateProcess = { throw IllegalStateException("terminate boom") },
                    block = { logDir, out, err, register ->
                        createdLogDir = logDir
                        createdOut = out
                        createdErr = err
                        Files.writeString(logDir.resolve("trace.1"), "openat(AT_FDCWD, \"/etc/hosts\", O_RDONLY) = 3\n")
                        register(OwnedStraceProcess(started, pgid = null))
                        "trace"
                    },
                )
            }
            assertFalse(Files.exists(checkNotNull(createdLogDir)), "temp strace dir must not leak when terminate throws")
            assertFalse(Files.exists(checkNotNull(createdOut)), "temp stdout file must not leak when terminate throws")
            assertFalse(Files.exists(checkNotNull(createdErr)), "temp stderr file must not leak when terminate throws")
        } finally {
            started.destroyForcibly()
        }
    }
}
