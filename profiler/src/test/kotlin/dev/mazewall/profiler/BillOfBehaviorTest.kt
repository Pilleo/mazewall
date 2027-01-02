package dev.mazewall.profiler.api
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.compiler.BobCompiler
import dev.mazewall.sbob.runtime.SbobParser
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.nio.file.Files
import java.nio.file.Paths
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class BillOfBehaviorTest {
    @Test
    fun `copy equality and hash code use immutable behavior fields`() {
        val original = BillOfBehavior(opens = setOf("/tmp/input"))
        val equivalent = original.copy()
        val changed = original.copy(execs = setOf("/usr/bin/tool"))

        assertEquals(original, equivalent)
        assertEquals(original.hashCode(), equivalent.hashCode())
        assertFalse(original == changed)
    }

    @Test
    fun `DTO equality and copy preserve sbobEvidence boundBehaviorDigest jvmStackTrace and openFlagsEvidence`() {
        val evidence =
            dev.mazewall.profiler.compiler.SbobObservationEvidence(
                openDetails =
                    mapOf(
                        "/tmp/input" to
                            dev.mazewall.profiler.compiler.ObservedOpenDetail(
                                flagMasks = setOf(0L),
                                hasIncompleteFlags = false,
                                processes = setOf("java"),
                            ),
                    ),
            )
        val plain = BillOfBehavior(opens = setOf("/tmp/input"))
        val withEvidence = BillOfBehavior.withEvidence(opens = setOf("/tmp/input"), sbobEvidence = evidence)
        assertFalse(plain == withEvidence)
        assertEquals(withEvidence, withEvidence.copy())
        assertEquals(withEvidence.hashCode(), withEvidence.copy().hashCode())

        val i1 = ProfileIntegrity(complete = true, warnings = emptyList(), boundBehaviorDigest = "aaa")
        val i2 = ProfileIntegrity(complete = true, warnings = emptyList(), boundBehaviorDigest = "bbb")
        assertFalse(i1 == i2)
        assertEquals(i1, i1.copy())

        val event = TraceEvent.Open(Tid(1), "OPENAT", "/tmp/a", 0L, 0)
        event.jvmStackTrace = arrayOf(StackTraceElement("Pkg", "fn", "Pkg.kt", 10))
        val copiedEvent = event.copy(tid = Tid(2))
        assertEquals(1, copiedEvent.jvmStackTrace?.size)
        assertEquals("fn", copiedEvent.jvmStackTrace?.single()?.methodName)

        val obs =
            ProfileObservation.Syscall(
                correlation = ObservationCorrelation(1, Tid(1)),
                source = ObservationSource.USER_NOTIF,
                name = "OPENAT",
                args = listOf(0L, 1L, 2L),
                paths = listOf("/tmp/a"),
                openFlags = 0L,
                openFlagsEvidence = OpenFlagsEvidence.Complete(0L),
            )
        val copiedObs = obs.copy(openFlagsEvidence = OpenFlagsEvidence.Complete(64L))
        assertEquals(64L, copiedObs.openFlags)
        assertEquals(OpenFlagsEvidence.Complete(64L), copiedObs.openFlagsEvidence)
    }

    @Test
    fun `behavior and result snapshot stack-frame arrays`() {
        val event = TraceEvent(1, "OPEN", longArrayOf(1), listOf("/tmp"))
        val source = arrayOf(StackTraceElement("Original", "read", "File.kt", 1))
        val behavior = BillOfBehavior(opens = mutableSetOf("/tmp"), stackProfile = mapOf(event to listOf(source)))
        val result = ProfilingResult("value", behavior, mapOf(event to listOf(source)))
        source[0] = StackTraceElement("Mutated", "read", "File.kt", 2)
        behavior.stackProfile[event]!![0][0] = StackTraceElement("Exposed", "read", "File.kt", 3)
        result.stackProfile[event]!![0][0] = StackTraceElement("Exposed", "read", "File.kt", 3)

        assertEquals("Original", behavior.stackProfile[event]!![0][0].className)
        assertEquals("Original", result.stackProfile[event]!![0][0].className)
    }

    @Test
    fun `stack-profile equality and hash use frame content rather than array identity`() {
        val event = TraceEvent(1, "OPEN", longArrayOf(1), listOf("/tmp"))
        val frame = StackTraceElement("Class", "method", "File.kt", 1)
        val left = BillOfBehavior(stackProfile = mapOf(event to listOf(arrayOf(frame))))
        val right = BillOfBehavior(stackProfile = mapOf(event to listOf(arrayOf(frame))))

        assertEquals(left, right)
        assertEquals(left.hashCode(), right.hashCode())
    }

    @Test
    fun `stack trace JSON preserves syscall and frame identity`() {
        val event = TraceEvent(1, "OPEN", longArrayOf(1), listOf("/tmp"))
        val stack = arrayOf(StackTraceElement("Class", "method", "File.kt", 1))

        val json = BillOfBehavior(stackProfile = mapOf(event to listOf(stack))).toStackTracesJson()

        assertTrue(json.contains("OPEN"))
        assertTrue(json.contains("Class"))
    }

    @Test
    fun `baseline path profile removes only covered path capabilities`() {
        val behavior = BillOfBehavior(
            opens = setOf("/tmp/legit", "/etc/passwd"),
            fsWritePaths = setOf("/tmp/write", "/var/log/syslog"),
            execs = setOf("/bin/ls", "/usr/bin/evil"),
        )

        val filtered = behavior.filterPaths(
            BaselinePathProfile(
                exactPaths = setOf("/etc/passwd"),
                pathPrefixes = setOf("/var/log", "/usr/bin"),
            ),
        )

        assertEquals(setOf("/tmp/legit"), filtered.opens)
        assertEquals(setOf("/tmp/write"), filtered.fsWritePaths)
        assertEquals(setOf("/bin/ls"), filtered.execs)
    }

    @Test
    fun `unknown syscall names are ignored while decoding persisted behavior`() {
        val behavior = BillOfBehavior.decodeJson(
            """
            {
                "opens": [],
                "fsWritePaths": [],
                "syscalls": ["NON_EXISTENT_SYSCALL"],
                "execs": [],
                "stackProfile": []
            }
            """.trimIndent(),
            requireKnownSyscalls = false,
        )

        assertTrue(behavior.syscalls.isEmpty())
    }

    @ParameterizedTest(name = "unsupported io_uring opcode IORING_OP_{0} makes coverage incomplete")
    @ValueSource(strings = ["CONNECT", "FALLOCATE", "FTRUNCATE", "BIND", "URING_CMD", "FUTURE_OP"])
    fun `unsupported io uring observations make coverage incomplete without granting paths`(opcode: String) {
        val observations = listOf(
            ProfileObservation.IoUring(
                ObservationCorrelation(1, Tid(1)),
                ObservationSource.USER_NOTIF,
                "IORING_OP_$opcode",
                listOf("/tmp/observed"),
            ),
        )
        val behavior = BobCompiler.compileObservations(observations)
        val coverage = ProfilingCoverage.infer(
            strategy = ProfileStrategy.USER_NOTIF,
            strategyReason = "test",
            processWide = false,
            observations = observations,
            stacks = StackAttribution.SKIPPED,
            droppedEvents = 0,
            drainComplete = true,
            environment = ProfileEnvironment("test", EbpfLoad.Denied("test")),
        )

        assertTrue(behavior.opens.isEmpty(), opcode)
        assertTrue(behavior.fsWritePaths.isEmpty(), opcode)
        assertFalse(coverage.complete, opcode)
        assertFailsWith<IncompleteProfileException> { behavior.toPolicy(coverage = coverage) }
        assertNotNull(behavior.toPolicyAllowingIncomplete(coverage = coverage))
    }

    @Test
    fun `test plus operator merges stack traces without data loss`() {
        val event = TraceEvent(0, "OPEN", longArrayOf(1), listOf("/test"))

        val stack1 = arrayOf(StackTraceElement("Class1", "method1", "File1.kt", 1))
        val stack2 = arrayOf(StackTraceElement("Class2", "method2", "File2.kt", 2))

        val bob1 =
            BillOfBehavior(
                stackProfile = mapOf(event to listOf(stack1)),
            )

        val bob2 =
            BillOfBehavior(
                stackProfile = mapOf(event to listOf(stack2)),
            )

        val merged = bob1 + bob2

        val traces = merged.stackProfile[event]
        assertTrue(traces != null)
        assertEquals(2, traces.size)
        assertEquals("Class1", traces[0][0].className)
        assertEquals("Class2", traces[1][0].className)
    }

    @Test
    fun `test plus operator merges other fields correctly`() {
        val bob1 =
            BillOfBehavior(
                opens = setOf("/read1"),
                fsWritePaths = setOf("/write1"),
                syscalls = setOf(Syscall.OPEN),
                execs = setOf("/bin/ls"),
            )

        val bob2 =
            BillOfBehavior(
                opens = setOf("/read2"),
                fsWritePaths = setOf("/write2"),
                syscalls = setOf(Syscall.GETPID),
                execs = setOf("/bin/sh"),
            )

        val merged = bob1 + bob2

        assertEquals(setOf("/read1", "/read2"), merged.opens)
        assertEquals(setOf("/write1", "/write2"), merged.fsWritePaths)
        assertEquals(setOf(Syscall.OPEN, Syscall.GETPID), merged.syscalls)
        assertEquals(setOf("/bin/ls", "/bin/sh"), merged.execs)
    }

    @Test
    fun `test toPolicy translates fields correctly`() {
        val bob =
            BillOfBehavior(
                opens = setOf("/read"),
                fsWritePaths = setOf("/write"),
                syscalls = setOf(Syscall.OPEN, Syscall.CONNECT),
            )

        // Deny-list mode base policy (blocks OPEN, so should unblock it)
        val denyPolicy = dev.mazewall.enforcer.api.ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build()
        val compiledDeny = bob.toPolicyAllowingIncomplete(denyPolicy)
        assertEquals(setOf("/read"), compiledDeny.allowedFsReadPaths.map { it.value }.toSet())
        assertEquals(setOf("/write"), compiledDeny.allowedFsWritePaths.map { it.value }.toSet())

        // Allow-list mode base policy
        val policy = bob.toPolicyAllowingIncomplete(
            dev.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(
                    dev.mazewall.platform.syscall.SeccompAction
                    .ACT_ERRNO(),
                ).build(),
        )
        assertEquals(
            dev.mazewall.platform.syscall.SeccompAction
            .ACT_ERRNO(),
                policy.defaultAction,
        )

        val policyDenyList = bob.toPolicyAllowingIncomplete()
        assertEquals(dev.mazewall.platform.syscall.SeccompAction.ACT_ALLOW, policyDenyList.defaultAction)
        assertTrue(policyDenyList.isSyscallAllowed(Syscall.OPEN))
        assertTrue(policyDenyList.isSyscallAllowed(Syscall.CONNECT))
    }

    @Test
    fun `test toDsl generates correct snippets`() {
        val bob =
            BillOfBehavior(
                opens = setOf("/read"),
                fsWritePaths = setOf("/write"),
                syscalls = setOf(Syscall.OPEN),
            )

        // Deny-list base DSL
        val dslDeny =
            bob
                .toDslAllowingIncomplete(
                    "dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().block(Syscall.OPEN).build()",
                    dev.mazewall.enforcer.api.ProcessPolicyBuilder
                        .denyList()
                        .blockNetwork()
                        .blockProcessCreation()
                        .block(Syscall.OPEN)
                        .build(),
                )
        assertTrue(dslDeny.contains("WorkerPolicyBuilder.from(dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().block(Syscall.OPEN).build())"))
        assertTrue(dslDeny.contains("Syscall.OPEN"))
        assertTrue(dslDeny.contains(".allowFsRead(\"/read\")"))
        assertTrue(dslDeny.contains(".allowFsWrite(\"/write\")"))

        // Allow-list base DSL
        val allowBase =
            dev.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(
                    dev.mazewall.platform.syscall.SeccompAction
                    .ACT_ERRNO(),
                ).build()
        val dslAllow = bob.toDslAllowingIncomplete(
            "ProcessPolicyBuilder.denyList().denyExecutableMappings().defaultAction(SeccompAction.ACT_ERRNO()).build()",
            allowBase,
        )
        assertTrue(dslAllow.contains(".allow("))
        assertTrue(dslAllow.contains("Syscall.OPEN"))
    }

    @Test
    fun `generated DSL escapes read and write path literals`() {
        val path = "cost\$5 \"quoted\" \\ name\nline\tcolumn\rreturn\bback\u0001end"
        val behavior = BillOfBehavior(opens = setOf("/tmp/read-$path"), fsWritePaths = setOf("/tmp/write-$path"))
        val dsl = behavior.toDslAllowingIncomplete()
        val escaped = """cost\${'$'}5 \"quoted\" \\ name\nline\tcolumn\rreturn\bback\u0001end"""

        assertTrue(dsl.lineSequence().any { it == """    .allowFsRead("/tmp/read-$escaped")""" })
        assertTrue(dsl.lineSequence().any { it == """    .allowFsWrite("/tmp/write-$escaped")""" })
    }

    @Test
    fun `test path pruning resolves redundant directories`() {
        val bob =
            BillOfBehavior(
                opens = setOf(
                    "/home",
                    "/home/leanid",
                    "/home/leanid/.sdkman",
                    "/tmp/config.json",
                    "/tmp",
                ),
                fsWritePaths = setOf(
                    "/var/log",
                    "/var/log/app.log",
                ),
            )

        val policy = bob.toPolicyAllowingIncomplete(
            dev.mazewall.enforcer.api.ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )

        // Verifying the compiled policy allowed paths are pruned to keep the most generic parent (covers all children)!
        assertEquals(setOf("/home", "/tmp"), policy.allowedFsReadPaths.map { it.value }.toSet())
        assertEquals(setOf("/var/log"), policy.allowedFsWritePaths.map { it.value }.toSet())

        // Verifying the generated DSL is also pruned!
        val dsl = bob.toDslAllowingIncomplete()
        assertTrue(dsl.contains(".allowFsRead(\"/home\")"))
        assertTrue(dsl.contains(".allowFsRead(\"/tmp\")"))
        assertFalse(dsl.contains(".allowFsRead(\"/home/leanid/.sdkman\")"))
        assertFalse(dsl.contains(".allowFsRead(\"/tmp/config.json\")"))
        assertTrue(dsl.contains(".allowFsWrite(\"/var/log\")"))
        assertFalse(dsl.contains(".allowFsWrite(\"/var/log/app.log\")"))
    }

    @Test
    fun `test JSON serialization and deserialization roundtrip`() {
        val bob =
            BillOfBehavior(
                opens = setOf("/home/user/read1", "/home/user/read2"),
                fsWritePaths = setOf("/home/user/write1"),
                syscalls = setOf(Syscall.OPEN, Syscall.CONNECT),
                execs = setOf("/bin/ls", "/bin/sh"),
            )

        val json = bob.encodeBehaviorJson()
        val parsed = BillOfBehavior.decodeJson(json, requireKnownSyscalls = false)

        assertEquals(bob.opens, parsed.opens)
        assertEquals(bob.fsWritePaths, parsed.fsWritePaths)
        assertEquals(bob.syscalls, parsed.syscalls)
        assertEquals(bob.execs, parsed.execs)
    }

    @Test
    fun `test network endpoints JSON roundtrip with IPv6 and IPv4`() {
        val bob = BillOfBehavior(
            connects = setOf(
                NetworkEndpoint("2001:db8::1", null),
                NetworkEndpoint("2001:db8::1", 8080),
                NetworkEndpoint("127.0.0.1", null),
                NetworkEndpoint("127.0.0.1", 443),
            ),
        )

        val json = bob.encodeBehaviorJson()
        val parsed = BillOfBehavior.decodeJson(json, requireKnownSyscalls = false)

        assertEquals(bob.connects, parsed.connects)
        assertTrue(parsed.connects.contains(NetworkEndpoint("2001:db8::1", null)))
        assertTrue(parsed.connects.contains(NetworkEndpoint("2001:db8::1", 8080)))
        assertTrue(parsed.connects.contains(NetworkEndpoint("127.0.0.1", null)))
        assertTrue(parsed.connects.contains(NetworkEndpoint("127.0.0.1", 443)))
    }

    @Test
    fun `endpoint parser preserves an empty bracket literal instead of inventing an empty host`() {
        val original = BillOfBehavior(connects = setOf(NetworkEndpoint("[]", null)))

        val parsed = BillOfBehavior.decodeJson(original.encodeBehaviorJson(), requireKnownSyscalls = false)

        assertEquals(setOf(NetworkEndpoint("[]", null)), parsed.connects)
    }

    @Test
    fun `test JSON serialization auto-prunes redundant paths`() {
        val bob =
            BillOfBehavior(
                opens = setOf(
                    "/home",
                    "/home/leanid",
                    "/home/leanid/.sdkman",
                    "/tmp/config.json",
                    "/tmp",
                ),
                fsWritePaths = setOf(
                    "/var/log",
                    "/var/log/app.log",
                ),
                syscalls = setOf(Syscall.OPEN),
            )

        val json = bob.encodeBehaviorJson()
        val parsed = BillOfBehavior.decodeJson(json, requireKnownSyscalls = false)

        // Verifying that they are pruned to the most generic parent!
        assertEquals(setOf("/home", "/tmp"), parsed.opens)
        assertEquals(setOf("/var/log"), parsed.fsWritePaths)
        assertEquals(setOf(Syscall.OPEN), parsed.syscalls)
    }

    @Test
    fun `test loading from file and stream`() {
        val bob =
            BillOfBehavior(
                opens = setOf("/home/user/read"),
                fsWritePaths = setOf("/home/user/write"),
                syscalls = setOf(Syscall.OPEN),
            )

        val tempFile = Files.createTempFile("bob_test", ".yaml")
        try {
            Files.writeString(tempFile, bob.toRuntimeProfileYaml("bob-test"))

            val fromFileProfile = SbobParser.parseRuntimeProfile(tempFile)
            assertEquals("bob-test", fromFileProfile.metadata.name)
            assertEquals(listOf("open"), fromFileProfile.spec.syscalls)
            assertTrue(fromFileProfile.spec.opens.any { it.path == "/home/user/read" })

            Files.newInputStream(tempFile).use { stream ->
                val fromStreamProfile = SbobParser.parseRuntimeProfile(stream)
                assertEquals(fromFileProfile, fromStreamProfile)
            }
        } finally {
            Files.deleteIfExists(tempFile)
        }
    }

    @Test
    fun `test JSON serialization and deserialization roundtrip preserves stackProfile`() {
        val event1 = TraceEvent(0, "OPEN", longArrayOf(1, 2), listOf("/test1"))
        val event2 = TraceEvent(0, "CLOSE", longArrayOf(3), listOf("/test2"))

        val stack1 = arrayOf(
            StackTraceElement("app", "java.base", "11.0", "java.io.FileInputStream", "open0", "FileInputStream.java", 123),
            StackTraceElement("app", "demo.vulnapp", "1.0", "demo.vulnapp.Service", "doWork", "Service.kt", 12),
        )
        val stack2 = arrayOf(
            StackTraceElement("Class2", "method2", "File2.kt", 2),
        )

        val bob = BillOfBehavior(
            opens = setOf("/test1", "/test2"),
            syscalls = setOf(Syscall.OPEN, Syscall.CLOSE),
            stackProfile = mapOf<TraceEvent, List<Array<StackTraceElement>>>(
                event1 to listOf(stack1),
                event2 to listOf(stack2),
            ),
        )

        val json = bob.encodeBehaviorJson()
        val parsed = BillOfBehavior.decodeJson(json, requireKnownSyscalls = false)

        assertEquals(bob.opens, parsed.opens)
        assertEquals(bob.syscalls, parsed.syscalls)

        // Assert stack profile exists and event keys match
        assertEquals(bob.stackProfile.size, parsed.stackProfile.size)

        val parsedEvent1 = parsed.stackProfile.keys.find { it.syscallName == "OPEN" }
        assertTrue(parsedEvent1 != null)
        assertEquals(event1.paths, parsedEvent1.paths)

        val parsedTraces1 = parsed.stackProfile[parsedEvent1]!!
        assertEquals(1, parsedTraces1.size)
        assertEquals(stack1.size, parsedTraces1[0].size)
        assertEquals("java.io.FileInputStream", parsedTraces1[0][0].className)
        assertEquals("open0", parsedTraces1[0][0].methodName)
        assertEquals("FileInputStream.java", parsedTraces1[0][0].fileName)
        assertEquals(123, parsedTraces1[0][0].lineNumber)
        assertEquals("java.base", parsedTraces1[0][0].moduleName)
    }

    @Test
    fun `toPolicy should resolve relative paths against baseCwd`() {
        val bob = BillOfBehavior(opens = setOf("config/settings.json"))
        val baseCwd = Paths.get("/opt/app")
        val policy = bob.toPolicyAllowingIncomplete(baseCwd = baseCwd)

        assertEquals(setOf("/opt/app/config/settings.json"), policy.allowedFsReadPaths.map { it.value }.toSet())
    }

    @Test
    fun `toPolicy should throw on observed execs without allowIncomplete`() {
        val bob = BillOfBehavior(execs = setOf("/usr/bin/bash"))
        assertFailsWith<IncompleteProfileException> {
            bob.toPolicy()
        }
    }

    @Test
    fun `toPolicy should throw on relative paths when baseCwd is missing`() {
        val bob = BillOfBehavior(opens = setOf("config/settings.json"))

        assertFailsWith<IllegalArgumentException> {
            bob.toPolicyAllowingIncomplete()
        }
    }

    @Test
    fun `toDsl without coverage evidence is incomplete`() {
        val bob = BillOfBehavior(opens = setOf("/tmp/a"))
        assertFailsWith<IncompleteProfileException> {
            bob.toDsl(coverage = ProfilingCoverage.absent())
        }
    }

    @Test
    fun `ProfilingResult toDsl requires complete coverage evidence unless allowIncomplete`() {
        val coverageWithDroppedEvents = ProfilingCoverage(
            strategy = ProfileStrategy.USER_NOTIF,
            strategyReason = "test",
            processWide = false,
            ioUring = IoUringVisibility.OBSERVED,
            pathResolution = PathResolutionQuality.RESOLVED,
            stacks = StackAttribution.CAPTURED,
            droppedEvents = 1,
            drainComplete = true,
            environment = ProfileEnvironment("6.1.0", EbpfLoad.Denied("test")),
            integrity = ProfileIntegrity(false, listOf("dropped 1 events")),
        )
        val result = ProfilingResult(
            value = 42,
            behavior = BillOfBehavior(opens = setOf("/tmp/a")),
            stackProfile = emptyMap(),
            coverage = coverageWithDroppedEvents,
        )

        assertFailsWith<IncompleteProfileException> {
            result.toDsl()
        }

        val dsl = result.toDslAllowingIncomplete()
        assertTrue(dsl.contains(".allowFsRead(\"/tmp/a\")"))
    }

    @Test
    fun `toDsl should throw on observed execs without allowIncomplete`() {
        val bob = BillOfBehavior(execs = setOf("/usr/bin/bash"))
        assertFailsWith<IncompleteProfileException> {
            bob.toDsl(coverage = ProfilingCoverage.absent())
        }
    }

    @Test
    fun `toDsl should throw on observed connects without allowIncomplete`() {
        val bob = BillOfBehavior(connects = setOf(NetworkEndpoint("127.0.0.1", 8080)))
        assertFailsWith<IncompleteProfileException> {
            bob.toDsl(coverage = ProfilingCoverage.absent())
        }
    }

    @Test
    fun `toDsl should emit destinations not enforced comment when allowIncomplete is true`() {
        val bob = BillOfBehavior(execs = setOf("/usr/bin/bash"))
        val dsl = bob.toDslAllowingIncomplete()
        assertTrue(dsl.contains("// WARNING: destinations not enforced - exec"))
    }

    @Test
    fun `encodeBehaviorJson should throw on relative paths`() {
        val bob = BillOfBehavior(opens = setOf("config/settings.json"))

        assertFailsWith<IllegalArgumentException> {
            bob.encodeBehaviorJson()
        }
    }

    @Test
    fun `test plus operator deduplicates identical stack traces`() {
        val event = TraceEvent(0, "OPEN", longArrayOf(1), listOf("/test"))

        val stack1 = arrayOf(StackTraceElement("Class1", "method1", "File1.kt", 1))
        val stack2 = arrayOf(StackTraceElement("Class1", "method1", "File1.kt", 1)) // Identical contents
        val stack3 = arrayOf(StackTraceElement("Class2", "method2", "File2.kt", 2)) // Different contents

        val bob1 = BillOfBehavior(
            stackProfile = mapOf(event to listOf(stack1)),
        )
        val bob2 = BillOfBehavior(
            stackProfile = mapOf(event to listOf(stack2, stack3)),
        )

        val merged = bob1 + bob2
        val traces = merged.stackProfile[event]!!

        assertEquals(2, traces.size) // Only stack1 and stack3 should remain, stack2 is a duplicate of stack1
        assertEquals("Class1", traces[0][0].className)
        assertEquals("Class2", traces[1][0].className)
    }

    @Test
    fun `toPolicy throws when coverage contains unmapped syscall observations without allowIncomplete`() {
        val observations = listOf(
            ProfileObservation.Syscall(
                ObservationCorrelation(1, Tid(1)),
                ObservationSource.STRACE,
                "UNMAPPED_TEST_SYSCALL",
                paths = emptyList(),
            ),
        )
        val bob = dev.mazewall.profiler.compiler.BobCompiler
            .compileObservations(observations)
        assertFalse(bob.syscalls.contains(Syscall.OPEN))
        assertTrue(bob.syscalls.isEmpty())

        val coverage = ProfilingCoverage.infer(
            strategy = ProfileStrategy.USER_NOTIF,
            strategyReason = "t",
            processWide = false,
            observations = observations,
            stacks = StackAttribution.SKIPPED,
            droppedEvents = 0,
            drainComplete = true,
            environment = ProfileEnvironment("t", EbpfLoad.Denied("x")),
        )
        assertFalse(coverage.complete)
        assertTrue(coverage.warnings.any { it.contains("unmapped syscall") && it.contains("UNMAPPED_TEST_SYSCALL") })

        assertFailsWith<IncompleteProfileException> {
            bob.toPolicy(coverage = coverage)
        }

        // With allowIncomplete = true, it compiles cleanly
        val policy = bob.toPolicyAllowingIncomplete(coverage = coverage)
        assertTrue(policy.isSyscallAllowed(Syscall.READ))
    }

    @Test
    fun `JSON roundtrip preserves sbobEvidence and null StackTraceElement metadata`() {
        val original =
            BillOfBehavior.withEvidence(
                opens = setOf("/etc/hosts"),
                fsWritePaths = setOf("/tmp/out.log"),
                syscalls = setOf(Syscall.OPENAT, Syscall.EXECVE, Syscall.CONNECT),
                execs = setOf("/usr/bin/env"),
                connects = setOf(NetworkEndpoint("127.0.0.1", 8080)),
                stackProfile =
                    mapOf(
                        TraceEvent(0, "OPEN", longArrayOf(0L), listOf("/etc/hosts")) to
                            listOf(arrayOf(StackTraceElement(null, null, null, "pkg.App", "run", null, -1))),
                    ),
                sbobEvidence =
                    dev.mazewall.profiler.compiler.SbobObservationEvidence(
                        openDetails =
                            mapOf(
                                "/etc/hosts" to
                                    dev.mazewall.profiler.compiler.ObservedOpenDetail(
                                        flagMasks = setOf(0L),
                                        hasIncompleteFlags = false,
                                        processes = setOf("/usr/bin/app"),
                                    ),
                            ),
                        execDetails =
                            mapOf(
                                "/usr/bin/env" to
                                    dev.mazewall.profiler.compiler.ObservedExecDetail(
                                        resolvedArgvs = setOf(listOf("/usr/bin/env", "id")),
                                        hasUnresolvedArgv = false,
                                    ),
                            ),
                        connectProtocols =
                            mapOf(
                                NetworkEndpoint("127.0.0.1", 8080) to setOf(dev.mazewall.profiler.compiler.ObservedTransportProtocol.TCP),
                            ),
                    ),
            )

        val json = original.encodeBehaviorJson()
        val decoded = BillOfBehavior.decodeJson(json, requireKnownSyscalls = true)
        assertEquals(original.toRuntimeProfileYaml("svc"), decoded.toRuntimeProfileYaml("svc"))
        val decodedFrame = decoded.stackProfile.values
            .single()
            .single()
            .single()
        assertEquals(null, decodedFrame.classLoaderName)
        assertEquals(null, decodedFrame.moduleName)
        assertEquals(null, decodedFrame.moduleVersion)
        assertEquals(null, decodedFrame.fileName)

        val badProtocolJson = json.replace("\"TCP\"", "\"UNKNOWN_PROTO\"")
        assertFailsWith<IllegalArgumentException> {
            BillOfBehavior.decodeJson(badProtocolJson, requireKnownSyscalls = false)
        }
    }

    @Test
    fun `JSON roundtrip rekeys openDetails under PathNormalizer canonical paths`() {
        val unnormalized = "/etc/../etc/hosts"
        val original =
            BillOfBehavior.withEvidence(
                opens = setOf(unnormalized),
                syscalls = setOf(Syscall.OPENAT),
                sbobEvidence =
                    dev.mazewall.profiler.compiler.SbobObservationEvidence(
                        openDetails =
                            mapOf(
                                unnormalized to
                                    dev.mazewall.profiler.compiler.ObservedOpenDetail(
                                        flagMasks = setOf(0x80000L), // O_CLOEXEC
                                        hasIncompleteFlags = false,
                                        processes = setOf("/usr/bin/app"),
                                    ),
                            ),
                    ),
            )
        val decoded = BillOfBehavior.decodeJson(original.encodeBehaviorJson(), requireKnownSyscalls = true)
        val profile = decoded.toRuntimeProfile("svc")
        val open = profile.spec.opens.single { it.path == "/etc/hosts" }
        assertTrue("O_CLOEXEC" in open.flags, "Expected O_CLOEXEC in ${open.flags}")
        assertEquals(listOf("/usr/bin/app"), open.processes)
    }

    @Test
    fun `JSON roundtrip preserves unix abstract digit-hex netlink and tagged udp endpoints`() {
        val original =
            BillOfBehavior(
                connects =
                    setOf(
                        NetworkEndpoint("unix:/var/run/service.sock", null),
                        NetworkEndpoint("unix-abstract:0102", null),
                        NetworkEndpoint("netlink:", null),
                        NetworkEndpoint("udp:127.0.0.53", 53),
                    ),
            )
        val parsed = BillOfBehavior.decodeJson(original.encodeBehaviorJson(), requireKnownSyscalls = false)
        assertEquals(original.connects, parsed.connects)
    }

    @Test
    fun `encodeBehaviorJson rolls up pruned child openDetails into surviving ancestor directory`(
        @org.junit.jupiter.api.io.TempDir tempDir: java.nio.file.Path,
    ) {
        val dir = tempDir.toRealPath()
        val childA = dir.resolve("a.conf")
        val childB = dir.resolve("sub/b.conf")
        Files.createDirectories(childB.parent)
        Files.writeString(childA, "a")
        Files.writeString(childB, "b")
        val original =
            BillOfBehavior.withEvidence(
                opens = setOf(dir.toString(), childA.toString(), childB.toString()),
                syscalls = setOf(Syscall.OPENAT),
                sbobEvidence =
                    dev.mazewall.profiler.compiler.SbobObservationEvidence(
                        openDetails =
                            mapOf(
                                dir.toString() to
                                    dev.mazewall.profiler.compiler.ObservedOpenDetail(
                                        flagMasks = setOf(0L),
                                        hasIncompleteFlags = false,
                                        processes = setOf("/usr/bin/app"),
                                    ),
                                childA.toString() to
                                    dev.mazewall.profiler.compiler.ObservedOpenDetail(
                                        flagMasks = setOf(0x80000L), // O_CLOEXEC
                                        hasIncompleteFlags = false,
                                        processes = setOf("/usr/bin/helper"),
                                    ),
                                childB.toString() to
                                    dev.mazewall.profiler.compiler.ObservedOpenDetail(
                                        flagMasks = setOf(1L),
                                        hasIncompleteFlags = true,
                                        processes = setOf("/usr/bin/worker"),
                                    ),
                            ),
                    ),
            )
        val dto = original.toDto()
        assertEquals(setOf(dir.toString()), dto.opens)
        val merged = dto.sbobEvidence?.openDetails?.get(dir.toString())
        assertEquals(setOf(0L, 1L, 0x80000L), merged?.flagMasks)
        assertTrue(merged?.hasIncompleteFlags == true)
        assertEquals(setOf("/usr/bin/app", "/usr/bin/helper", "/usr/bin/worker"), merged.processes)
    }

    @Test
    fun `toDto sorts connects resolvedArgvs openFlagsUnknownSymbols and stackProfile deterministically`() {
        val openA =
            TraceEvent.Open(
                tid = Tid(1),
                syscallName = "OPENAT",
                path = "/b",
                flags = 0L,
                mode = 0,
                openFlagsEvidence = OpenFlagsEvidence.Incomplete(0L, linkedSetOf("Z_FLAG", "A_FLAG")),
            )
        val openB =
            TraceEvent.Open(
                tid = Tid(2),
                syscallName = "OPENAT",
                path = "/a",
                flags = 0L,
                mode = 0,
                openFlagsEvidence = OpenFlagsEvidence.Incomplete(0L, linkedSetOf("B_FLAG", "A_FLAG")),
            )
        val frame = StackTraceElement("pkg.App", "run", "App.kt", 10)
        val bob =
            BillOfBehavior.withEvidence(
                opens = setOf("/a", "/b"),
                execs = setOf("/bin/tool"),
                connects = linkedSetOf(NetworkEndpoint("127.0.0.1", 9000), NetworkEndpoint("127.0.0.1", 5432)),
                syscalls = setOf(Syscall.OPENAT, Syscall.EXECVE, Syscall.CONNECT),
                stackProfile = linkedMapOf(openA to listOf(arrayOf(frame)), openB to listOf(arrayOf(frame))),
                sbobEvidence =
                    dev.mazewall.profiler.compiler.SbobObservationEvidence(
                        execDetails =
                            mapOf(
                                "/bin/tool" to
                                    dev.mazewall.profiler.compiler.ObservedExecDetail(
                                        resolvedArgvs = linkedSetOf(listOf("/bin/tool", "z"), listOf("/bin/tool", "a")),
                                        hasUnresolvedArgv = false,
                                    ),
                            ),
                    ),
            )
        val dto = bob.toDto()
        assertEquals(listOf("127.0.0.1:5432", "127.0.0.1:9000"), dto.connects.toList())
        assertEquals(
            listOf(listOf("/bin/tool", "a"), listOf("/bin/tool", "z")),
            dto.sbobEvidence
                ?.execDetails
                ?.get("/bin/tool")
                ?.resolvedArgvs
                ?.toList(),
        )
        assertEquals(listOf(listOf("/a"), listOf("/b")), dto.stackProfile.map { it.paths })
        assertEquals(listOf("A_FLAG", "B_FLAG"), dto.stackProfile[0].openFlagsUnknownSymbols.toList())
        assertEquals(listOf("A_FLAG", "Z_FLAG"), dto.stackProfile[1].openFlagsUnknownSymbols.toList())
    }
}
