package dev.mazewall.profiler.conformance

import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.compiler.ObservedBindKind
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class GoJvmEnricherReportAdapterTest {
    @Test
    fun `parses demangled HotSpot signatures into exact JVM descriptors`() {
        val cases =
            listOf(
                "java.lang.String com.example.Foo.bar(java.nio.file.Path, int)" to
                    ParsedJvmFrame("com.example.Foo", "bar", "(Ljava/nio/file/Path;I)Ljava/lang/String;"),
                "void ClusterDemoApp.main(java.lang.String[])" to
                    ParsedJvmFrame("ClusterDemoApp", "main", "([Ljava/lang/String;)V"),
                "byte[][] com.example.Outer\$Inner.transform(boolean, byte, char, short, long, float, double)" to
                    ParsedJvmFrame("com.example.Outer\$Inner", "transform", "(ZBCSJFD)[[B"),
                "void com.example.Caller\$\$Lambda+0x00007f001.run()" to
                    ParsedJvmFrame("com.example.Caller\$\$Lambda+0x00007f001", "run", "()V"),
            )
        for ((raw, expected) in cases) {
            assertEquals(expected, GoJvmEnricherReportAdapter.parseHotSpotSignature(raw), "mismatch for '$raw'")
        }
    }

    @Test
    fun `fails closed when policy_eligibility or coverage_complete is true`() {
        assertThrows(IllegalArgumentException::class.java) {
            GoJvmEnricherReportAdapter.fromJson("""{"schema_version":1,"policy_eligibility":true,"coverage_complete":false}""")
        }
        assertThrows(IllegalArgumentException::class.java) {
            GoJvmEnricherReportAdapter.fromJson("""{"schema_version":1,"policy_eligibility":false,"coverage_complete":true}""")
        }
    }

    @Test
    fun `maps open flags, fs mutations, tcp, udp, unix, exec argv, and leaf-first frames`() {
        val reportJson =
            """
            {
              "schema_version": 1,
              "policy_eligibility": false,
              "coverage_complete": false,
              "bpf_counts": { "reserve_failed": 0, "ringbuf_errors": 0, "enrichment_queue_dropped": 0, "cooldown_skipped": 0 },
              "quality_counts": { "resolved": 6, "cold_unready": 0, "definition_timeout": 0, "task_mismatch": 0, "error_stack": 0 },
              "observations": [
                {
                  "pid": 1234,
                  "syscall": "openat",
                  "open_flags": 0,
                  "path": "/tmp/read.txt",
                  "frames": [
                    { "frame_type": "native", "function_name": "libc.so.6 openat" },
                    { "frame_type": "jvm", "function_name": "java.lang.String com.example.App.read(java.nio.file.Path)", "source_file": "App.java", "source_line": 12, "bci": 4 },
                    { "frame_type": "jvm", "function_name": "void com.example.App.main(java.lang.String[])", "source_file": "App.java", "source_line": 5 }
                  ]
                },
                {
                  "pid": 1234,
                  "syscall": "openat2",
                  "open_flags": 577,
                  "path": "/tmp/write.txt",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.example.App.write(java.nio.file.Path)" }
                  ]
                },
                {
                  "pid": 1234,
                  "syscall": "renameat2",
                  "path": "/tmp/mut-src.txt",
                  "new_path": "/tmp/mut-dst.txt",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.example.App.move()" }
                  ]
                },
                {
                  "pid": 1234,
                  "syscall": "connect",
                  "net_proto": "tcp",
                  "net_addr": "127.0.0.1",
                  "net_port": 8080,
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.example.App.tcp()" }
                  ]
                },
                {
                  "pid": 1234,
                  "syscall": "connect",
                  "net_proto": "udp",
                  "net_addr": "127.0.0.1",
                  "net_port": 9090,
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.example.App.udp()" }
                  ]
                },
                {
                  "pid": 1234,
                  "syscall": "connect",
                  "net_proto": "unix",
                  "net_addr": "/tmp/s11.sock",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.example.App.unix()" }
                  ]
                },
                {
                  "pid": 1234,
                  "syscall": "execve",
                  "path": "/bin/true",
                  "exec_args": ["/bin/true", "mw-arg-alpha", "mw-arg-beta"],
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.example.App.exec()" }
                  ]
                }
              ]
            }
            """.trimIndent()

        val doc = GoJvmEnricherReportAdapter.fromJson(reportJson)
        assertFalse(doc.coverage.complete)
        assertEquals(StackAttribution.CAPTURED, doc.coverage.stacks)
        verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)

        assertTrue("/tmp/read.txt" in doc.behavior.opens)
        assertFalse("/tmp/read.txt" in doc.behavior.fsWritePaths)
        assertTrue("/tmp/write.txt" in doc.behavior.opens)
        assertTrue("/tmp/write.txt" in doc.behavior.fsWritePaths)
        assertTrue("/tmp/mut-src.txt" in doc.behavior.fsWritePaths)
        assertTrue("/tmp/mut-dst.txt" in doc.behavior.fsWritePaths)

        val tcpEndpoint = NetworkEndpoint("127.0.0.1", 8080)
        val udpEndpoint = NetworkEndpoint("127.0.0.1", 9090)
        val unixEndpoint = NetworkEndpoint("unix:/tmp/s11.sock", null)
        assertTrue(tcpEndpoint in doc.behavior.connects)
        assertTrue(udpEndpoint in doc.behavior.connects)
        assertTrue(unixEndpoint in doc.behavior.connects)
        assertEquals(setOf(ObservedTransportProtocol.TCP), doc.behavior.sbobEvidence.connectProtocols[tcpEndpoint])
        assertEquals(setOf(ObservedTransportProtocol.UDP), doc.behavior.sbobEvidence.connectProtocols[udpEndpoint])

        val unixEvent =
            doc.behavior.stackProfile.keys
                .firstOrNull { "/tmp/s11.sock" in it.paths }
        assertNotNull(unixEvent)
        assertEquals(ConnectResolution.Resolved(unixEndpoint), unixEvent!!.connectResolution)

        assertTrue("/bin/true" in doc.behavior.execs)
        assertEquals(
            setOf(listOf("/bin/true", "mw-arg-alpha", "mw-arg-beta")),
            doc.behavior.sbobEvidence.execDetails["/bin/true"]
                ?.resolvedArgvs,
        )

        val readEntry =
            doc.behavior.stackProfile.entries
                .first { (ev, _) -> "/tmp/read.txt" in ev.paths }
        val frames = readEntry.value.first()
        assertEquals(2, frames.size)
        assertEquals("com.example.App", frames[0].className)
        assertEquals("read", frames[0].methodName)
        assertEquals("App.java", frames[0].fileName)
        assertEquals(12, frames[0].lineNumber)
        assertEquals("main", frames[1].methodName)

        val details = readEntry.key.stackFrameDetails
        assertNotNull(details)
        assertEquals("(Ljava/nio/file/Path;)Ljava/lang/String;", details!![0].descriptor)
        assertEquals(4L, details[0].bci)
        assertEquals("([Ljava/lang/String;)V", details[1].descriptor)
    }

    @Test
    fun `preserves distinct overload descriptors when two traces open the same path with identical flags`() {
        val reportJson =
            """
            {
              "schema_version": 1,
              "policy_eligibility": false,
              "coverage_complete": false,
              "observations": [
                {
                  "pid": 42,
                  "syscall": "openat",
                  "open_flags": 0,
                  "path": "/tmp/overload.txt",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "java.lang.String com.example.App.openShared(java.nio.file.Path)" }
                  ]
                },
                {
                  "pid": 42,
                  "syscall": "openat",
                  "open_flags": 0,
                  "path": "/tmp/overload.txt",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "java.lang.String com.example.App.openShared(java.nio.file.Path, int)" }
                  ]
                }
              ]
            }
            """.trimIndent()

        val doc = GoJvmEnricherReportAdapter.fromJson(reportJson)
        val descriptors =
            doc.behavior.stackProfile.entries
                .filter { (ev, _) -> "/tmp/overload.txt" in ev.paths }
                .flatMap { (ev, traces) ->
                    val details = ev.stackFrameDetails.orEmpty()
                    traces.flatMap { frames ->
                        frames.indices.mapNotNull { idx -> details.getOrNull(idx)?.descriptor }
                    }
                }.toSet()
        assertEquals(
            setOf("(Ljava/nio/file/Path;)Ljava/lang/String;", "(Ljava/nio/file/Path;I)Ljava/lang/String;"),
            descriptors,
        )
    }

    @Test
    fun `rejects void in parameter list and normalizes varargs to array descriptor`() {
        assertNull(GoJvmEnricherReportAdapter.parseHotSpotSignature("int com.example.App.bad(void)"))
        assertEquals(
            ParsedJvmFrame("com.example.App", "fmt", "(Ljava/lang/String;[Ljava/lang/Object;)V"),
            GoJvmEnricherReportAdapter.parseHotSpotSignature("void com.example.App.fmt(java.lang.String, java.lang.Object...)"),
        )
    }

    @Test
    fun `does not record AF_UNIX bind in connects and sets drainComplete false on drops or cold_unready`() {
        val reportJson =
            """
            {
              "schema_version": 1,
              "policy_eligibility": false,
              "coverage_complete": false,
              "quality_counts": { "resolved": 1, "cold_unready": 2, "definition_timeout": 0, "task_mismatch": 0, "error_stack": 0 },
              "observations": [
                {
                  "pid": 99,
                  "syscall": "bind",
                  "net_proto": "unix",
                  "net_addr": "/tmp/listen.sock",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.example.App.listen()" }
                  ]
                }
              ]
            }
            """.trimIndent()

        val doc = GoJvmEnricherReportAdapter.fromJson(reportJson)
        assertFalse(NetworkEndpoint("unix:/tmp/listen.sock", null) in doc.behavior.connects)
        assertTrue(ObservedBindKind.UNIX in doc.behavior.sbobEvidence.bindKinds)
        assertFalse(doc.coverage.drainComplete)
    }
}
