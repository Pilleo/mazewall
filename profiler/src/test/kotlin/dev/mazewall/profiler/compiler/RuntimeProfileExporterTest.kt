package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.TcpPortPolicy
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BaselinePathProfile
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.OpenFlagsEvidence
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.sbob.runtime.SbobParser
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class RuntimeProfileExporterTest {
    private val reservedEntityIds = setOf("host-entity", "host-entity-resolved", "host-entity-claimed")

    private fun completeCoverageFor(observations: List<ProfileObservation>): ProfilingCoverage =
        ProfilingCoverage.inferSubprocess(
            strategyReason = "test complete subprocess",
            observations = observations,
            droppedEvents = 0,
            drainComplete = true,
            environment = ProfileEnvironment("6.12.0", EbpfLoad.Denied("unprivileged"), ioUringDisabled = true),
        )

    @Test
    fun `envelope validates non-blank inputs omits empty sections and never stamps managed-by User`() {
        assertThrows(IllegalArgumentException::class.java) {
            BillOfBehavior.EMPTY.toRuntimeProfile("  ")
        }
        assertThrows(IllegalArgumentException::class.java) {
            BillOfBehavior.EMPTY.toRuntimeProfile("valid-name", subject = "")
        }

        val corr = ObservationCorrelation(10, Tid(10))
        val obs =
            listOf(
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", emptyList(), listOf("/etc/hosts"), openFlags = 0L)
                    .withProcessContext(ExecArgvResolution.NotApplicable, "/usr/bin/app"),
            )
        val bob = BobCompiler.compileObservations(obs)
        val coverage = completeCoverageFor(obs)

        val defaultDoc = bob.toRuntimeProfile("app-profile", coverage = coverage)
        assertEquals(RuntimeProfileDocument.API_VERSION_V1BETA1, defaultDoc.apiVersion)
        assertEquals(RuntimeProfileDocument.KIND_RUNTIME_PROFILE, defaultDoc.kind)
        assertEquals("host", defaultDoc.subject)
        assertEquals("app-profile", defaultDoc.metadata.name)
        assertEquals("host", defaultDoc.metadata.labels[RuntimeProfileDocument.LABEL_SUBJECT_TYPE])
        assertEquals("0.4.0", defaultDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_SPEC_VERSION])
        assertEquals("completed", defaultDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_STATUS])
        assertEquals("complete", defaultDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])
        assertFalse(RuntimeProfileDocument.ANNOTATION_MANAGED_BY in defaultDoc.metadata.annotations)

        val containerDoc = bob.toRuntimeProfile("container-prof", subject = "container", coverage = null)
        assertEquals("container", containerDoc.subject)
        assertEquals("container", containerDoc.metadata.labels[RuntimeProfileDocument.LABEL_SUBJECT_TYPE])
        assertEquals("incomplete", containerDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_STATUS])
        assertEquals("partial", containerDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])
        assertFalse(RuntimeProfileDocument.ANNOTATION_MANAGED_BY in containerDoc.metadata.annotations)

        val yaml = BillOfBehavior.EMPTY.toRuntimeProfileYaml("empty-prof")
        assertFalse(yaml.contains("architectures:"))
        assertFalse(yaml.contains("capabilities:"))
        assertFalse(yaml.contains("opens:"))
        assertFalse(yaml.contains("execs:"))
        assertFalse(yaml.contains("egress:"))
        assertFalse(yaml.contains("syscalls:"))
        assertFalse(yaml.contains("endpoints:"))
        assertFalse(yaml.contains("ingress:"))
        assertFalse(yaml.contains("subtract:"))
        assertFalse(yaml.contains("seccompProfile:"))
        assertFalse(yaml.contains("identifiedCallStacks:"))
        assertFalse(yaml.contains("sbob/managed-by"))
    }

    @Test
    fun `syscalls use lowercase Linux names and decode open flags across amd64 and arm64 with unknown-bit fallback`() {
        val amdDecoded =
            OpenFlagsDecoder.decode(
                0x410000L or 0x101000L or 0x40L or 0x80L or 0x100L or 0x200L or 0x400L or 0x800L or 0x2000L or 0x4000L or 0x8000L or 0x20000L or 0x40000L or 0x80000L or 0x200000L or 2L,
                Arch.AMD64,
            )
        assertFalse(amdDecoded.hasUnknownBits)
        assertEquals(
            listOf(
                "O_RDWR",
                "O_TMPFILE",
                "O_SYNC",
                "O_CREAT",
                "O_EXCL",
                "O_NOCTTY",
                "O_TRUNC",
                "O_APPEND",
                "O_NONBLOCK",
                "O_ASYNC",
                "O_DIRECT",
                "O_LARGEFILE",
                "O_NOFOLLOW",
                "O_NOATIME",
                "O_CLOEXEC",
                "O_PATH",
            ),
            amdDecoded.symbols,
        )

        val armDecoded = OpenFlagsDecoder.decode(0x4000L or 0x8000L or 0x10000L or 0x20000L or 1L, Arch.AARCH64)
        assertFalse(armDecoded.hasUnknownBits)
        assertEquals(listOf("O_WRONLY", "O_DIRECT", "O_LARGEFILE", "O_DIRECTORY", "O_NOFOLLOW"), armDecoded.symbols)

        val unknownBit = OpenFlagsDecoder.decode((1L shl 31) or 0L, Arch.AMD64)
        assertTrue(unknownBit.hasUnknownBits)
        assertEquals(listOf("O_RDONLY"), unknownBit.symbols)

        val invalidAccMode = OpenFlagsDecoder.decode(3L, Arch.AMD64)
        assertTrue(invalidAccMode.hasUnknownBits)
        assertEquals(emptyList<String>(), invalidAccMode.symbols)

        val corr = ObservationCorrelation(11, Tid(11))
        val obsWithUnknownBit =
            listOf(
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", emptyList(), listOf("/tmp/x"), openFlags = (1L shl 31))
                    .withProcessContext(ExecArgvResolution.NotApplicable, "/usr/bin/helper"),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "FSTATAT", emptyList(), listOf("/tmp/x")),
            )
        val bob = BobCompiler.compileObservations(obsWithUnknownBit)
        val doc = bob.toRuntimeProfile("unknown-bit-prof", coverage = completeCoverageFor(obsWithUnknownBit))
        assertEquals("completed", doc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_STATUS])
        assertEquals("partial", doc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])
        assertEquals(listOf("newfstatat", "openat"), doc.spec.syscalls)
        assertFalse("*" in doc.spec.syscalls)
        val openEntry = doc.spec.opens.single()
        assertEquals("/tmp/x", openEntry.path)
        assertEquals(listOf("O_RDONLY"), openEntry.flags)
        assertEquals(listOf("/usr/bin/helper"), openEntry.processes)
    }

    @Test
    fun `manual opens and openerless events never stamp JVM binary and execs never emit path-only entries`() {
        val manualBob =
            BillOfBehavior(
                opens = setOf("/etc/read.conf", "/etc/both.conf"),
                fsWritePaths = setOf("/var/write.log", "/etc/both.conf"),
                execs = setOf("/usr/bin/tool"),
                syscalls = setOf(Syscall.OPENAT, Syscall.EXECVE),
            )
        val doc = manualBob.toRuntimeProfile("manual")
        assertEquals("incomplete", doc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_STATUS])
        assertEquals("partial", doc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])

        val opensByPath = doc.spec.opens.associateBy { it.path }
        assertEquals(listOf("O_RDWR"), opensByPath.getValue("/etc/both.conf").flags)
        assertEquals(listOf("O_RDONLY"), opensByPath.getValue("/etc/read.conf").flags)
        assertEquals(listOf("O_WRONLY"), opensByPath.getValue("/var/write.log").flags)
        assertTrue(opensByPath.values.all { it.processes.isEmpty() })

        val execEntry = doc.spec.execs.single()
        assertEquals("/usr/bin/tool", execEntry.path)
        assertEquals(listOf("⋯⋯"), execEntry.args)

        val stackEventOpen = TraceEvent.Open(Tid(2), "OPENAT", "/etc/stack.conf", 0L, 0, openFlagsEvidence = OpenFlagsEvidence.Incomplete(0L, setOf("open_how.flags")))
        val stackEventExec = TraceEvent.Exec(Tid(2), "EXECVE", "/bin/echo", listOf("/bin/echo", "hi"), null)
        val stackBob =
            BillOfBehavior(
                opens = setOf("/etc/stack.conf"),
                execs = setOf("/bin/echo"),
                stackProfile = mapOf(stackEventOpen to emptyList(), stackEventExec to emptyList()),
            )
        val stackDoc = stackBob.toRuntimeProfile("from-stack")
        assertEquals("partial", stackDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])
        assertEquals(
            listOf("/bin/echo", "hi"),
            stackDoc.spec.execs
            .single()
            .args,
        )
    }

    @Test
    fun `execve exports captured argv and failed argv read emits double-ellipsis and partial completion`() {
        val corrA = ObservationCorrelation(100, Tid(100))
        val corrB = ObservationCorrelation(101, Tid(101))
        val obsResolved =
            listOf(
                ProfileObservation
                    .Syscall(corrA, ObservationSource.USER_NOTIF, "EXECVE", paths = listOf("/usr/bin/env"))
                    .withProcessContext(ExecArgvResolution.Resolved(listOf("env", "--version")), null),
                ProfileObservation
                    .Syscall(corrB, ObservationSource.USER_NOTIF, "OPENAT", emptyList(), listOf("/etc/app.cfg"), openFlags = 0L)
                    .withProcessContext(ExecArgvResolution.NotApplicable, "/usr/bin/other"),
                ProfileObservation.Syscall(corrA, ObservationSource.USER_NOTIF, "OPENAT", emptyList(), listOf("/etc/env.cfg"), openFlags = 0L),
            )
        val cleanBob = BobCompiler.compileObservations(obsResolved)
        val cleanDoc = cleanBob.toRuntimeProfile("clean-exec", coverage = completeCoverageFor(obsResolved))
        assertEquals("completed", cleanDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_STATUS])
        assertEquals("complete", cleanDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])
        assertEquals(1, cleanDoc.spec.execs.size)
        assertEquals(
            listOf("env", "--version"),
            cleanDoc.spec.execs
            .single()
            .args,
        )

        val opensByPath = cleanDoc.spec.opens.associateBy { it.path }
        assertEquals(listOf("/usr/bin/other"), opensByPath.getValue("/etc/app.cfg").processes)
        assertEquals(emptyList<String>(), opensByPath.getValue("/etc/env.cfg").processes)

        val obsFailedArgv =
            listOf(
                ProfileObservation
                    .Syscall(corrA, ObservationSource.USER_NOTIF, "EXECVEAT", paths = listOf("/usr/bin/curl"))
                    .withProcessContext(
                        ExecArgvResolution.Failed(ExecArgvResolution.Reason.MEMORY_READ_FAILED, "EPERM"),
                        null,
                    ),
            )
        val failedBob = BobCompiler.compileObservations(obsFailedArgv)
        val failedDoc = failedBob.toRuntimeProfile("failed-argv", coverage = completeCoverageFor(obsFailedArgv))
        assertEquals("completed", failedDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_STATUS])
        assertEquals("partial", failedDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])
        assertEquals(
            listOf("⋯⋯"),
            failedDoc.spec.execs
            .single()
            .args,
        )
    }

    @Test
    fun `egress classifies IP literals DNS names local IPC and homogeneous vs heterogeneous socket protocols`() {
        val homogeneousTid = Tid(1)
        val mixedTid = Tid(2)
        val corrHom = ObservationCorrelation(1, homogeneousTid)
        val corrMixed = ObservationCorrelation(2, mixedTid)
        val observations =
            listOf(
                ProfileObservation.Syscall(corrHom, ObservationSource.USER_NOTIF, "SOCKET", args = listOf(2L, 1L, 0L)),
                ProfileObservation.Connect(corrHom, ObservationSource.USER_NOTIF, NetworkEndpoint("Api.Example.COM", 443)),
                ProfileObservation
                    .Connect(corrHom, ObservationSource.USER_NOTIF, NetworkEndpoint("192.0.2.10", 8443))
                    .withTransportProtocol(ObservedTransportProtocol.TCP),
                ProfileObservation.Connect(corrHom, ObservationSource.USER_NOTIF, NetworkEndpoint("udp:198.51.100.5", 53)),
                ProfileObservation.Connect(corrHom, ObservationSource.USER_NOTIF, NetworkEndpoint("sctp:2001:db8::1%2", 9000)),
                ProfileObservation.Connect(corrHom, ObservationSource.USER_NOTIF, NetworkEndpoint("unix:/tmp/ignored.sock", null)),
                ProfileObservation.Connect(corrHom, ObservationSource.USER_NOTIF, NetworkEndpoint("netlink:", null)),
                ProfileObservation.Syscall(corrMixed, ObservationSource.USER_NOTIF, "SOCKET", args = listOf(2L, 1L, 0L)),
                ProfileObservation.Syscall(corrMixed, ObservationSource.USER_NOTIF, "SOCKET", args = listOf(2L, 2L, 17L)),
                ProfileObservation.Connect(corrMixed, ObservationSource.USER_NOTIF, NetworkEndpoint("unknown-proto.internal", 8080)),
            )
        val bob = BobCompiler.compileObservations(observations)
        val doc = bob.toRuntimeProfile("net-prof")
        assertTrue(doc.spec.egress.none { it.identifier in reservedEntityIds })
        assertTrue(doc.spec.egress.all { it.type == "external" })

        val byHost =
            doc.spec.egress.associateBy { neighbor ->
                neighbor.ipAddresses.firstOrNull() ?: neighbor.dnsNames.first()
            }
        assertFalse("/tmp/ignored.sock" in byHost)

        val apiNeighbor = byHost.getValue("api.example.com")
        assertEquals(listOf(RuntimeProfileDocument.Port("TCP-443", "TCP", 443)), apiNeighbor.ports)

        val udpNeighbor = byHost.getValue("198.51.100.5")
        assertEquals(listOf(RuntimeProfileDocument.Port("UDP-53", "UDP", 53)), udpNeighbor.ports)

        val sctpNeighbor = byHost.getValue("2001:db8:0:0:0:0:0:1")
        assertEquals(listOf(RuntimeProfileDocument.Port("SCTP-9000", "SCTP", 9000)), sctpNeighbor.ports)

        val ambiguousNeighbor = byHost.getValue("unknown-proto.internal")
        val ambiguousPort = ambiguousNeighbor.ports.single()
        assertEquals(8080, ambiguousPort.port)
        assertEquals("", ambiguousPort.protocol)
        assertNull(ambiguousPort.name)
    }

    @Test
    fun `plus filterPaths and round trip into SbobParser project preserve kernel grants`(
        @TempDir tempDir: Path,
    ) {
        val dataFile = Files.writeString(tempDir.resolve("data.txt"), "hello")
        val outFile = tempDir.resolve("out.log")
        val helperBin = Path.of("/bin/true").toRealPath().toString()
        val noiseFile = "/usr/lib/noise.so"

        val corr = ObservationCorrelation(50, Tid(50))
        val obs1 =
            listOf(
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", emptyList(), listOf(dataFile.toString(), noiseFile), openFlags = 0L)
                    .withProcessContext(ExecArgvResolution.NotApplicable, helperBin),
            )
        val obs2 =
            listOf(
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", emptyList(), listOf(outFile.toString()), openFlags = 1L or 0x40L)
                    .withProcessContext(ExecArgvResolution.NotApplicable, helperBin),
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, "EXECVE", paths = listOf(helperBin))
                    .withProcessContext(ExecArgvResolution.Resolved(listOf(helperBin)), null),
                ProfileObservation
                    .Connect(corr, ObservationSource.USER_NOTIF, NetworkEndpoint("127.0.0.1", 8443))
                    .withTransportProtocol(ObservedTransportProtocol.TCP),
            )
        val merged = (BobCompiler.compileObservations(obs1) + BobCompiler.compileObservations(obs2))
            .filterPaths(BaselinePathProfile(exactPaths = setOf(noiseFile)))
        assertFalse(noiseFile in merged.opens)

        val yaml = merged.toRuntimeProfileYaml("roundtrip")
        val parsed = SbobParser.parseRuntimeProfile(yaml)
        val projection = SbobParser.project(
            parsed,
            dev.mazewall.enforcer.api.ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
            denyExecutableMappings = false,
        )
        assertTrue(projection.policy.isSyscallAllowed(Syscall.OPENAT))
        assertTrue(projection.policy.isSyscallAllowed(Syscall.EXECVE))
        assertTrue(projection.policy.allowedFsReadPaths.any { it.value == dataFile.toRealPath().toString() })
        assertTrue(projection.policy.allowedFsWritePaths.any { it.value == outFile.toString() })
        assertTrue(projection.policy.allowedFsExecutePaths.any { it.value == helperBin })
        assertEquals(TcpPortPolicy.allow(8443), projection.policy.tcpConnectPolicy)

        val result = ProfilingResult("ok", merged, emptyMap(), completeCoverageFor(obs2), obs2)
        val doc = ProfileDocument.from(result)
        assertEquals(merged.toRuntimeProfileYaml("res", coverage = result.coverage), result.toRuntimeProfileYaml("res"))
        assertEquals(doc.toRuntimeProfileYaml("res"), result.toRuntimeProfileYaml("res"))
    }
}
