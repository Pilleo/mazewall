package io.mazewall.ffi.internal

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeStackContexts
import io.mazewall.platform.engine.*
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType
import java.lang.reflect.Executable
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Modifier
import java.nio.file.Path
import java.util.Optional
import java.util.concurrent.atomic.AtomicReference

private typealias Transport = RealNativeStackContextsTransport

class RealNativeStackContextsTest {
    private var calls = 0
    private var status = 0
    private var expectedRequest: MemorySegment? = null
    private var expectedOutput: MemorySegment? = null

    @Test
    fun `forged attached carrier key cannot access capability or issue an operation`() {
        val transport = Transport()
        val contexts = adapter(transport)
        val owner = task(contexts).worker.owner
        val type = RealNativeStackContexts::class.java.declaredClasses.single { it.simpleName == "AttachedReceipt" }
        val constructor = type.declaredConstructors.single().apply { isAccessible = true }

        fun field(name: String): Any =
            RealNativeStackContexts::class.java
                .getDeclaredField(name)
            .apply { isAccessible = true }
                .get(contexts)
        val forged = constructor.newInstance(
            contexts,
            Any(),
            field("binding"),
            field("runtime"),
            field("bridge"),
            field("corruption"),
            owner,
            null,
            { _: Int -> },
        ) as WorkerRegistrationReceipt
        assertThrows<IllegalArgumentException> { contexts.registerCurrent(owner, forged) }
        assertThrows<IllegalArgumentException> { contexts.recoverWorker(forged) }
        assertTrue(transport.operations.isEmpty())
        assertTrue(transport.bridgeCalls.isEmpty())
    }

    @Test
    fun `binding is accessible on an actual platform worker and not closed at retirement`() {
        val fixture = Transport()
        val contexts = adapter(fixture)
        val lease = task(contexts)
        val binding = contexts.javaClass
            .getDeclaredField("binding")
            .apply { isAccessible = true }
            .get(contexts)
        val result = AtomicReference<LiveRead>()
        val failure = AtomicReference<Throwable>()
        val thread = Thread.ofPlatform().unstarted {
            try {
                result.set(contexts.copy(lease))
            } catch (thrown: Throwable) {
                failure.set(thrown)
            }
        }
        thread.start()
        thread.join(5000)
        assertFalse(thread.isAlive)
        assertNull(failure.get())
        assertTrue(result.get() is LiveRead.Available)
        assertEquals(LiveCompletion.Complete, contexts.retireInstallation(lease.worker.owner))
        assertSame(
            binding,
            contexts.javaClass
            .getDeclaredField("binding")
            .apply { isAccessible = true }
            .get(contexts),
        )
        val arena = binding.javaClass
            .getDeclaredField("arena")
            .apply { isAccessible = true }
            .get(binding) as Arena
        assertTrue(arena.scope().isAlive)
    }

    @Test
    fun `minted IDs cannot alias retained installation generation worker task or enrollment tokens`() {
        for (id in listOf(2L, 3L, 4L, 5L, 6L, 7L, 8L)) {
            val fixture = Transport()
            MemorySegment.ofArray(fixture.record).set(JAVA_LONG.withByteAlignment(1), 80, id)
            val contexts = adapter(fixture)
            assertEquals(LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult), contexts.copy(task(contexts)), "publication=$id")
        }
        for ((op, offset, ids) in listOf(Triple(3, 40L, listOf(2L, 3L, 6L, 7L)), Triple(4, 48L, listOf(2L, 3L, 4L, 6L, 7L)))) {
            for (id in ids) {
                val fixture = Transport()
                fixture.receiptOverride = offset to id
                val contexts = adapter(fixture)
                assertEquals(LiveFailureReason.Malformed, (operation(op, contexts, task(contexts)) as LiveSetup.Refused).failure.reason)
            }
        }
    }

    @Test
    fun `JNI deployment tuple preserves uint64 bits and rejects malformed process identities`() {
        val method = RealNativeStackContexts.Companion.javaClass.declaredMethods
            .single { it.name == "deploymentProcess" }
            .apply { isAccessible = true }
        assertEquals(process, method.invoke(RealNativeStackContexts.Companion, longArrayOf(-1, Long.MIN_VALUE, 41)))
        for (tuple in listOf(
            longArrayOf(),
                longArrayOf(1, 2),
                longArrayOf(1, 2, 41, 4),
                longArrayOf(0, 2, 41),
                longArrayOf(1, 0, 41),
                longArrayOf(1, 2, 0),
                longArrayOf(1, 2, -1),
            longArrayOf(
                1,
                2,
            Int.MAX_VALUE.toLong() + 1,
            ),
        )) {
            assertThrows<InvocationTargetException> { method.invoke(RealNativeStackContexts.Companion, tuple) }
        }
    }

    @Test
    fun `info validates exact process readiness limits unused fields and per operation pairs`() {
        val readInfo = RealNativeStackContexts.Companion.javaClass.declaredMethods
            .single { it.name == "readInfo" }
            .apply { isAccessible = true }

        fun check(fixture: Transport) {
            val contexts = adapter(fixture)
            val binding = contexts.javaClass
                .getDeclaredField("binding")
                .apply { isAccessible = true }
                .get(contexts)
            readInfo.invoke(RealNativeStackContexts.Companion, binding, process, 3)
        }
        check(Transport())
        for (offset in listOf(0L, 4L, 16L, 24L, 32L, 36L, 40L, 44L, 48L, 52L, 56L, 60L)) {
            val fixture = Transport()
            val bytes = MemorySegment.ofArray(fixture.infoRecord)
            if (offset == 16L || offset == 24L) {
                bytes.set(JAVA_LONG.withByteAlignment(1), offset, 0)
            } else {
                bytes.set(JAVA_INT.withByteAlignment(1), offset, if (offset == 60L) 1 else 0)
            }
            assertThrows<InvocationTargetException>("info offset=$offset") { check(fixture) }
        }
        val legal = setOf(0 to 0, 5 to 11, 5 to 12, 5 to 13, 5 to 19, 4 to 10, 7 to 15, 6 to 16, 8 to 18)
        for (status in (0..8).toList() + listOf(Int.MIN_VALUE)) {
            for (reason in 0..23) {
            val fixture = Transport()
            fixture.infoStatus = status
            fixture.infoReason = reason
            if (status == 0 && reason == 0) {
                check(fixture)
            } else {
                val thrown = assertThrows<InvocationTargetException> { check(fixture) }.cause!!
                assertEquals((status to reason) in legal, thrown.javaClass.simpleName == "NativeRefusal", "$status/$reason")
            }
        }
        }
    }

    @Test
    fun `bounded buffers reject short long and misaligned views without reading guards`() {
        val header = RealNativeStackContexts.Companion.javaClass.declaredMethods
            .single { it.name == "header" }
            .apply { isAccessible = true }
        Arena.ofConfined().use { arena ->
            val guarded = arena.allocate(2168, 8).fill(0x5a)
            val view = guarded.asSlice(8, 2152)
            view.fill(0)
            view.set(JAVA_INT, 0, 1)
            view.set(JAVA_INT, 4, 2152)
            assertEquals(0, header.invoke(RealNativeStackContexts.Companion, view, 2152, 0))
            for (invalid in listOf(guarded.asSlice(8, 2151), guarded.asSlice(8, 2153), guarded.asSlice(9, 2152))) {
                assertThrows<InvocationTargetException> { header.invoke(RealNativeStackContexts.Companion, invalid, 2152, 0) }
            }
            for (offset in (0L until 8) + (2160L until 2168)) assertEquals(0x5a.toByte(), guarded.get(java.lang.foreign.ValueLayout.JAVA_BYTE, offset))
        }
    }

    @Test
    fun `enrollment tuple corruption retains original cleanup owner and never yields partial enrollment`() {
        val invalid =
            listOf(
                longArrayOf(),
                longArrayOf(3, 1, 1),
                longArrayOf(3, 2, 1, 6, 7),
                longArrayOf(0, 1, 1, 6, 7),
                longArrayOf(3, 1, 1, 0, 7),
                longArrayOf(3, 1, 1, 6, 6),
                longArrayOf(
                    3,
                    1,
                    1,
                    6,
            1L shl 60,
                ),
            )
        for (tuple in invalid) {
            val fixture = Transport()
            fixture.enrollmentTuple = tuple
            val contexts = adapter(fixture)
            val owner = task(contexts).worker.enrollment.owner
            val result = contexts.enroll(owner, listOf(String::class.java), listOf(String::class.java.getDeclaredMethod("length"))) as LiveSetup.Refused
            assertEquals(LiveFailureReason.Malformed, result.failure.reason)
            assertEquals(listOf(6), fixture.operations)
            assertEquals(LiveCompletion.Complete, contexts.retireInstallation(owner))
            assertEquals(2L, longAt(fixture.requests.last(), 32))
        }
    }

    @Test
    fun `JNI exceptions keep exact cause and fatal errors escape without lifecycle admission`() {
        for (failure in listOf(IllegalStateException("pending JNI"), IllegalArgumentException("bad JNI"), OutOfMemoryError("fatal JNI"))) {
            val fixture = Transport()
            fixture.bridgeFailure = failure
            val contexts = adapter(fixture)
            val owner = task(contexts).worker.enrollment.owner
            if (failure is Error) {
                assertSame(failure, assertThrows<OutOfMemoryError> { contexts.enroll(owner, listOf(String::class.java), listOf(String::class.java.getDeclaredMethod("length"))) })
            } else {
                val refused = contexts.enroll(owner, listOf(String::class.java), listOf(String::class.java.getDeclaredMethod("length"))) as LiveSetup.Refused
                assertSame(failure, refused.failure.cause)
                assertEquals(LiveCompletion.Complete, contexts.retireInstallation(owner))
            }
            assertFalse(2 in fixture.operations)
        }
    }

    @Test
    fun `all receipt fields are checked and malformed reserve invents no cleanup owner`() {
        for (op in 1..8) {
            for (offset in listOf(0L, 4L, 8L, 12L, 16L, 24L, 32L, 40L, 48L, 56L, 64L, 72L, 76L, 80L, 84L)) {
            val fixture = Transport()
            fixture.receiptMutation = offset
            val contexts = adapter(fixture)
            val result = operation(op, contexts, task(contexts))
            val failure = when (result) {
                is LiveSetup.Refused -> result.failure
                is LiveCompletion.Refused -> result.failure
                else -> error("accepted receipt op=$op offset=$offset")
            }
            assertEquals(LiveFailureReason.Malformed, failure.reason)
            if (op == 1) assertEquals(listOf(1), fixture.operations)
        }
        }
    }

    @Test
    fun `malformed cleanup keeps distinct causes and first owner through pending and complete retry`() {
        val fixture = Transport()
        fixture.record[100] = 0
        fixture.receiptMutation = 4L
        val contexts = adapter(fixture)
        val lease = task(contexts)
        val owner = lease.worker.owner
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult), contexts.copy(lease))
        val latch = contexts.javaClass
            .getDeclaredField("corruption")
            .apply { isAccessible = true }
            .get(contexts) as AtomicReference<*>
        val retained = checkNotNull(latch.get())
        val primary = retained.javaClass
            .getDeclaredField("failure")
            .apply { isAccessible = true }
            .get(retained) as LiveFailure
        val firstCause = checkNotNull(primary.cause)
        val invalidation = retained.javaClass
            .getDeclaredField("invalidation")
            .apply { isAccessible = true }
            .get(retained) as AtomicReference<*>
        val automatic = invalidation.get() as LiveCompletion.Refused
        val invalidationCause = checkNotNull(automatic.failure.cause)
        assertNotSame(firstCause, invalidationCause, "Malformed invalidation B must not replay snapshot failure A")
        assertTrue(firstCause.stackTrace.any { it.methodName == "decodeFrames" })
        assertTrue(invalidationCause.stackTrace.any { it.methodName == "header" })

        fixture.receiptMutation = 12L
        val retirement = contexts.retireInstallation(owner) as LiveCompletion.Refused
        val retirementCause = checkNotNull(retirement.failure.cause)
        assertNotSame(firstCause, retirementCause)
        assertNotSame(invalidationCause, retirementCause)
        assertEquals(LiveFailureReason.Malformed, retirement.failure.reason)
        assertFalse(retirementCause.stackTrace.any { it.methodName == "header" })

        fixture.receiptMutation = null
        fixture.lifecycleStatus = 3
        fixture.lifecycleReason = 22
        assertEquals(LiveCompletion.Pending(LivePendingReason.CleanupPending), contexts.retireInstallation(owner))
        fixture.lifecycleStatus = 0
        fixture.lifecycleReason = 0
        assertEquals(LiveCompletion.Complete, contexts.retireInstallation(owner))
        assertSame(retained, latch.get())
        assertSame(
            owner,
            retained.javaClass
            .getDeclaredField("owner")
            .apply { isAccessible = true }
            .get(retained),
        )
        assertSame(
            primary,
            retained.javaClass
            .getDeclaredField("failure")
            .apply { isAccessible = true }
            .get(retained),
        )
        assertSame(firstCause, primary.cause)
        assertSame(automatic, invalidation.get())
        assertSame(invalidationCause, (invalidation.get() as LiveCompletion.Refused).failure.cause)
        assertSame(primary, (contexts.reserve(WorkerCapacity(1)) as LiveSetup.Refused).failure)
        assertEquals(listOf(6, 8, 8, 8), fixture.operations)
        fixture.requests.forEach { assertEquals(owner.installation.value, longAt(it, 32)) }
    }

    @Test
    fun `structural failure retains known owner failed invalidation and binding through retry`() {
        val fixture = Transport()
        fixture.record[100] = 0
        fixture.lifecycleStatus = 4
        fixture.lifecycleReason = 8
        val contexts = adapter(fixture)
        val lease = task(contexts)
        val binding = contexts.javaClass
            .getDeclaredField("binding")
            .apply { isAccessible = true }
            .get(contexts)
        assertTrue(contexts.copy(lease) is LiveRead.Incomplete)
        val latch = contexts.javaClass
            .getDeclaredField("corruption")
            .apply { isAccessible = true }
            .get(contexts) as AtomicReference<*>
        val retained = latch.get()!!
        assertSame(
            lease.worker.owner,
            retained.javaClass
            .getDeclaredField("owner")
            .apply { isAccessible = true }
            .get(retained),
        )
        val invalidation = retained.javaClass
            .getDeclaredField("invalidation")
            .apply { isAccessible = true }
            .get(retained) as AtomicReference<*>
        assertTrue(invalidation.get() is LiveCompletion.Refused)
        fixture.lifecycleStatus = 3
        fixture.lifecycleReason = 22
        assertEquals(LiveCompletion.Pending(LivePendingReason.CleanupPending), contexts.retireInstallation(lease.worker.owner))
        assertSame(
            binding,
            contexts.javaClass
            .getDeclaredField("binding")
            .apply { isAccessible = true }
            .get(contexts),
        )
        fixture.lifecycleStatus = 0
        fixture.lifecycleReason = 0
        assertEquals(LiveCompletion.Complete, contexts.retireInstallation(lease.worker.owner))
        assertEquals(listOf(6, 8, 8), fixture.operations)
    }

    @Test
    fun `old bootstrap descriptor remains callable and uses ambient snapshot`() {
        val identity = LiveStackBootstrap.LiveDeploymentIdentity(
            LiveStackBootstrap.Profile.CLOSED_V1,
            LiveStackBootstrap.Variant.ONLY,
            "not-qualified",
            emptyList(),
            emptyList(),
            emptyList(),
            "helper",
            emptyList(),
            emptyList(),
            listOf(2),
            Optional.empty(),
        )
        val previous = LinuxNative.engineIdentity as NativeEngine
        try {
            LinuxNative.setEngine(MockNativeEngine())
            val method = RealNativeStackContexts.Companion.javaClass.getDeclaredMethod(
                "bootstrap",
                Path::class.java,
                LiveStackBootstrap.LiveDeploymentIdentity::class.java,
            )
            assertEquals(NativeStackContexts::class.java, method.returnType)
            val contexts = method.invoke(RealNativeStackContexts.Companion, Path.of("/no-such-live-agent.so"), identity) as NativeStackContexts
            val failure = (contexts.reserve(WorkerCapacity(1)) as LiveSetup.Refused).failure
            assertEquals(LiveFailureStatus.Unsupported, failure.status)
            assertEquals(LiveFailureReason.RuntimeMismatch, failure.reason)
        } finally {
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `missing startup JNI refuses with retained cause before nonexistent artifact lookup`() {
        val identity = LiveStackBootstrap.LiveDeploymentIdentity(
            LiveStackBootstrap.Profile.CLOSED_V1,
            LiveStackBootstrap.Variant.ONLY,
            "not-qualified",
            emptyList(),
            emptyList(),
            emptyList(),
            "helper",
            emptyList(),
            emptyList(),
            listOf(2),
            Optional.empty(),
        )
        val previous = LinuxNative.engineIdentity as NativeEngine
        try {
            LinuxNative.setEngine(RealNativeEngine)
            val contexts = RealNativeStackContexts.bootstrap(Path.of("/no-such-live-agent.so"), identity)
            val failure = (contexts.reserve(WorkerCapacity(1)) as LiveSetup.Refused).failure
            assertEquals(LiveFailureStatus.Unsupported, failure.status)
            assertEquals(LiveFailureReason.MissingBinding, failure.reason)
            assertTrue(failure.cause is UnsatisfiedLinkError)
            assertEquals(LiveRead.Unsupported(LiveUnsupportedReason.MissingBinding), contexts.copy(task(contexts)))
            assertSame(UnsupportedNativeStackContexts, RealNativeEngine.stackContexts)
        } finally {
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `abiOracle matches actual header every member alignment and frame stride`() {
        val process = ProcessBuilder(Path.of("build", "abi-oracle", "layout-oracle").toAbsolutePath().toString()).start()
        val values = process.inputStream
            .bufferedReader()
            .readLines()
            .associate { line -> line.substringBefore('=') to line.substringAfter('=').toLong() }
        assertEquals(0, process.waitFor(), process.errorStream.bufferedReader().readText())
        for ((name, layout) in mapOf(
            "request" to LiveStackLayouts.request,
            "frame" to LiveStackLayouts.frame,
            "snapshot" to LiveStackLayouts.snapshot,
            "receipt" to LiveStackLayouts.receipt,
            "info" to LiveStackLayouts.info,
            "match_request" to LiveStackLayouts.matchRequest,
            "match_result" to LiveStackLayouts.matchResult,
        )) {
            val type = "mw_live_${name}_v1"
            assertEquals(layout.byteSize(), values["size.$type"], type)
            assertEquals(layout.byteAlignment(), values["align.$type"], type)
            for (member in layout.memberLayouts()) {
                val field = member.name().orElseThrow()
                assertEquals(
                    layout.byteOffset(
                        java.lang.foreign.MemoryLayout.PathElement
                    .groupElement(field),
                    ),
                        values["offset.$type.$field"],
                    "$type.$field",
                )
            }
        }
        assertEquals(16L, values["stride.mw_live_snapshot_v1.frames"])
    }

    @Test
    fun `setup keeps staging cleanup owner and seals actual input identities before registering`() {
        val fixture = Transport()
        val adapter = adapter(fixture)
        val staging = (adapter.reserve(WorkerCapacity(1)) as LiveSetup.Ready).value
        val method = String::class.java.getDeclaredMethod("length")
        val classes = mutableListOf(String::class.java)
        val methods = mutableListOf<Executable>(method)
        val enrollment = (adapter.enroll(staging, classes, methods) as LiveSetup.Ready).value
        classes.clear()
        methods.clear()
        assertSame(staging, enrollment.owner)
        assertSame(method, enrollment.methods.single().identity)
        assertEquals("()I", enrollment.methods.single().descriptor)
        val sealed = (adapter.seal(staging, enrollment) as LiveSetup.Ready).value
        assertNotSame(staging, sealed)
        val worker = (adapter.registerCurrent(sealed) as LiveSetup.Ready).value
        assertSame(sealed, worker.owner)
        val lease = (adapter.beginCurrent(worker) as LiveSetup.Ready).value
        assertEquals(TaskId(5), lease.task)
        assertEquals(listOf(1, 2, 3, 4), fixture.operations)
        assertEquals(listOf("enroll", "seal", "prepare"), fixture.bridgeCalls)
    }

    @Test
    fun `foreign owners refuse before transport or JNI`() {
        val fixture = Transport()
        val first = adapter(fixture)
        val second = adapter(fixture)
        val task = task(first)
        assertTrue(second.beginCurrent(task.worker) is LiveSetup.Refused)
        assertTrue(second.endCurrent(task) is LiveCompletion.Refused)
        assertTrue(second.copy(task) is LiveRead.Stale)
        assertTrue(second.enroll(task.worker.enrollment.owner, listOf(String::class.java), listOf(String::class.java.getDeclaredMethod("length"))) is LiveSetup.Refused)
        assertTrue(fixture.operations.isEmpty())
        assertTrue(fixture.bridgeCalls.isEmpty())
    }

    @Test
    fun `ordinary engines and ambient replacement do not affect owner-derived matcher`() {
        val previous = LinuxNative.engineIdentity as NativeEngine
        try {
            val fixture = Transport().apply { matchStatus = 1 }
            val contexts = adapter(fixture)
            val task = task(contexts)
            val snapshot = (contexts.copy(task) as LiveRead.Available).snapshot
            val arguments = LiveMatchArguments.Open0(0x2000L, 0, 0)

            assertSame(UnsupportedNativeStackContexts, RealNativeEngine.stackContexts)
            assertSame(UnsupportedNativeStackContexts, LinuxNative.snapshot().stackContexts)

            LinuxNative.setEngine(
                MockNativeEngine().let { mock ->
                    object : io.mazewall.platform.engine.NativeEngine by mock, NativeStackContextProvider {
                        override val stackContexts: NativeStackContexts = UnsupportedNativeStackContexts
                    }
                },
            )
            assertEquals(LiveArgumentMatch.Match, matchLiveArguments(task, snapshot, arguments))
            assertEquals(1, fixture.matchCalls)

            val unsupportedSnapshot = (contexts.copy(task) as LiveRead.Available).snapshot
            val unsupportedOwner = InstallationOwner(
                UnsupportedNativeStackContexts,
                process,
                InstallationId(2),
                WorkerCapacity(1),
            )
            val unsupportedTask = TaskLease(
                WorkerOwner(
                    unsupportedOwner.sealed(
                        Enrollment(unsupportedOwner, CodeGeneration(3), task.worker.enrollment.classes, task.worker.enrollment.methods),
                    ),
                    WorkerId(4),
                    Tid(42),
                ),
                TaskId(5),
            )
            assertEquals(
                LiveArgumentMatch.Unavailable,
                matchLiveArguments(unsupportedTask, unsupportedSnapshot, arguments),
            )
            val selfSnapshot = LiveSnapshot(
                unsupportedTask,
                snapshot.invocation,
                snapshot.publication,
                LiveBinding.Open0,
                snapshot.frames,
            )
            assertEquals(LiveArgumentMatch.Unsupported, matchLiveArguments(unsupportedTask, selfSnapshot, arguments))
        } finally {
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `malformed match output input mutation and nonfatal failures poison original owner once`() {
        val cases = listOf<Transport.() -> Unit>(
            { matchStatus = 2 },
            { matchStatus = 3 },
            {
                matchStatus = 1
                matchReturnStatus = 0
            },
            {
                matchStatus = 1
                matchVersionOverride = 2
            },
            {
                matchStatus = 1
                matchSizeOverride = 24
            },
            {
                matchStatus = 1
                matchReservedOverride = 1
            },
            {
                matchStatus = 1
                mutateMatchRequest = true
            },
            { matchFailure = IllegalStateException("match downcall failure") },
        )
        for (configure in cases) {
            val fixture = Transport().apply(configure)
            val adapter = adapter(fixture)
            val task = task(adapter)
            val snapshot = (adapter.copy(task) as LiveRead.Available).snapshot
            val result = matchLiveArguments(task, snapshot, LiveMatchArguments.Open0(0x3000L, 0, 0)) as LiveArgumentMatch.Corrupt
            assertEquals(LiveFailureStatus.InternalFailure, result.failure.status)
            assertEquals(LiveFailureReason.Malformed, result.failure.reason)
            assertNotNull(result.failure.cause)
            assertEquals(1, fixture.matchCalls)
            assertFalse(fixture.lastMatchOutput!!.scope().isAlive)
            assertEquals(1, fixture.operations.count { it == 6 })

            val second = matchLiveArguments(task, snapshot, LiveMatchArguments.Open0(0x3000L, 0, 0)) as LiveArgumentMatch.Corrupt
            assertSame(result.failure, second.failure)
            assertEquals(1, fixture.matchCalls)
        }
    }

    @Test
    fun `matchLiveArguments preserves interruption while poisoning and rethrows Error uncaught`() {
        val interruptedFixture = Transport().apply {
            matchFailure = InterruptedException("interrupted during downcall")
        }
        val interruptedAdapter = adapter(interruptedFixture)
        val interruptedTask = task(interruptedAdapter)
        val interruptedSnapshot = (interruptedAdapter.copy(interruptedTask) as LiveRead.Available).snapshot
        try {
            val result = matchLiveArguments(
                interruptedTask,
                interruptedSnapshot,
                LiveMatchArguments.Open0(0x4000L, 0, 0),
            ) as LiveArgumentMatch.Corrupt
            assertTrue(result.failure.cause is InterruptedException)
            assertTrue(Thread.currentThread().isInterrupted)
            assertEquals(1, interruptedFixture.operations.count { it == 6 })
        } finally {
            Thread.interrupted()
        }

        val fatalFixture = Transport().apply {
            matchFailure = LinkageError("fatal match failure")
        }
        val fatalAdapter = adapter(fatalFixture)
        val fatalTask = task(fatalAdapter)
        val fatalSnapshot = (fatalAdapter.copy(fatalTask) as LiveRead.Available).snapshot
        assertThrows<LinkageError> {
            matchLiveArguments(fatalTask, fatalSnapshot, LiveMatchArguments.Open0(0x4000L, 0, 0))
        }
        assertFalse(fatalFixture.lastMatchOutput!!.scope().isAlive)
        assertTrue(fatalFixture.operations.none { it == 6 })
    }

    @Test
    fun `match argument holders and adapter expose redacted representation without scalar or handle getters`() {
        val secretPath = 0x123456789abcde00L
        val open0 = LiveMatchArguments.Open0(secretPath, 0x80000, 0x1ff)
        val openat0 = LiveMatchArguments.Openat0(-100, secretPath, 0x80000, 0x1ff)
        assertEquals("Open0(redacted)", open0.toString())
        assertEquals("Openat0(redacted)", openat0.toString())
        assertFalse(open0.toString().contains(secretPath.toString()))
        assertFalse(open0.toString().contains("80000"))

        val forbiddenNames = setOf("copy", "getPathBits", "getFlagsBits", "getModeBits", "getDirfdBits")
        for (type in listOf(LiveMatchArguments::class.java, LiveMatchArguments.Open0::class.java, LiveMatchArguments.Openat0::class.java)) {
            val methods = type.declaredMethods.map { it.name }
            assertTrue(methods.none { it.startsWith("component") || it in forbiddenNames }, "$type leaked $methods")
        }
        val adapterPublicHandles = RealNativeStackContexts::class.java.declaredMethods.filter { method ->
            Modifier.isPublic(method.modifiers) && java.lang.invoke.MethodHandle::class.java.isAssignableFrom(method.returnType)
        }
        assertEquals(emptyList<String>(), adapterPublicHandles.map { it.name })
    }

    @Test
    fun `status helpers forward exact arguments once and preserve unsigned status bits`() {
        val lookup = MethodHandles.lookup()
        val info = lookup.findVirtual(javaClass, "info", MethodType.methodType(Int::class.javaPrimitiveType, MemorySegment::class.java, Int::class.javaPrimitiveType)).bindTo(this)
        val buffer = lookup
            .findVirtual(
            javaClass,
            "buffer",
            MethodType.methodType(Int::class.javaPrimitiveType, MemorySegment::class.java, Int::class.javaPrimitiveType, MemorySegment::class.java, Int::class.javaPrimitiveType),
        ).bindTo(this)
        Arena.ofConfined().use { arena ->
            val request = arena.allocate(88, 8)
            val out = arena.allocate(2152, 8)
            expectedRequest = request
            expectedOutput = out
            for (bits in (0..8).toList() + listOf(99, Int.MIN_VALUE, -1)) {
                status = bits
                val before = calls
                assertEquals(bits, SyscallInvoker.liveInfoStatus(info, out, 2152))
                assertEquals(bits, SyscallInvoker.liveBufferStatus(buffer, request, 88, out, 2152))
                assertEquals(before + 2, calls)
            }
        }
    }

    fun info(
        out: MemorySegment,
        bytes: Int,
    ): Int {
        assertSame(expectedOutput, out)
        assertEquals(2152L, out.byteSize())
        assertEquals(2152, bytes)
        calls++
        return status
    }

    fun buffer(
        request: MemorySegment,
        requestBytes: Int,
        out: MemorySegment,
        outBytes: Int,
    ): Int {
        assertSame(expectedRequest, request)
        assertEquals(88L, request.byteSize())
        assertEquals(88, requestBytes)
        return info(out, outBytes)
    }

    internal companion object {
        private val process = ProcessIdentity(Pid(41), ProcessCookie(ULong.MAX_VALUE), ProcessStartTicks(1uL shl 63))

        internal fun task(capability: NativeStackContexts): TaskLease {
            val staging = InstallationOwner(capability, process, InstallationId(2), WorkerCapacity(1))
            val method = String::class.java.getDeclaredMethod("length")
            val enrolled =
                Enrollment(staging, CodeGeneration(3), listOf(EnrolledClass(ClassToken(6), String::class.java)), listOf(EnrolledMethod(MethodToken(7), method, "length", "()I", method.modifiers)))
            return TaskLease(WorkerOwner(staging.sealed(enrolled), WorkerId(4), Tid(42)), TaskId(5))
        }

        // This constructs only a host transport fixture, never a bootstrap/deployment positive.
        internal fun adapter(
            transport: Transport,
            runtime: MockNativeEngine = MockNativeEngine().apply { process.tid = Tid(42) },
            mask: Int = 3,
            afterValidated: ((Int) -> Unit)? = null,
            includeMatchArguments: Boolean = true,
        ): NativeStackContexts {
            val bindingClass = RealNativeStackContexts::class.java.declaredClasses.single { it.simpleName == "Binding" }
            val bindingConstructor = bindingClass.declaredConstructors.single().apply { isAccessible = true }
            val lookup = MethodHandles.lookup()
            val info = lookup.findVirtual(Transport::class.java, "info", MethodType.methodType(Int::class.javaPrimitiveType, MemorySegment::class.java, Int::class.javaPrimitiveType)).bindTo(transport)
            val type = MethodType.methodType(Int::class.javaPrimitiveType, MemorySegment::class.java, Int::class.javaPrimitiveType, MemorySegment::class.java, Int::class.javaPrimitiveType)
            val lifecycle = lookup.findVirtual(Transport::class.java, "lifecycle", type).bindTo(transport)
            val copy = lookup.findVirtual(Transport::class.java, "copy", type).bindTo(transport)
            val matchArguments =
                if (includeMatchArguments) {
                    lookup.findVirtual(Transport::class.java, "matchArguments", type).bindTo(transport)
                } else {
                    null
                }
            val binding = bindingConstructor.newInstance(Arena.ofAuto(), SymbolLookup { Optional.empty() }, info, lifecycle, copy, matchArguments)
            val bridge = object : LiveStackBridge {
                override fun enroll(
                    installation: Long,
                    owners: Array<Class<*>>,
                    methods: Array<Executable>,
                ): LongArray {
                    transport.bridgeCalls.add("enroll")
                    transport.bridgeFailure?.let { throw it }
                    return transport.enrollmentTuple
                }

                override fun checkSeal(
                    installation: Long,
                    generation: Long,
                ) {
                    transport.bridgeCalls.add("seal")
                }

                override fun prepareWorker() {
                    transport.bridgeCalls.add("prepare")
                    transport.prepareWorkerFailure?.let { throw it }
                }
            }
            val constructor = RealNativeStackContexts::class.java.declaredConstructors
                .single { !it.isSynthetic && it.parameterCount == if (afterValidated == null) 5 else 6 }
                .apply { isAccessible = true }
            return if (afterValidated == null) {
                constructor.newInstance(binding, RuntimeSnapshot(runtime), process, bridge, mask) as NativeStackContexts
            } else {
                constructor.newInstance(binding, RuntimeSnapshot(runtime), process, bridge, mask, afterValidated) as NativeStackContexts
            }
        }

        internal fun operation(
            op: Int,
            adapter: NativeStackContexts,
            task: TaskLease,
        ): Any =
            when (op) {
                0 -> adapter.copy(task)
                1 -> adapter.reserve(WorkerCapacity(1))
                2 -> adapter.seal(task.worker.enrollment.owner, task.worker.enrollment)
                3 -> adapter.registerCurrent(task.worker.owner)
                4 -> adapter.beginCurrent(task.worker)
                5 -> adapter.endCurrent(task)
                6 -> adapter.invalidate(task.worker.owner)
                7 -> adapter.retireWorker(task.worker)
                8 -> adapter.retireInstallation(task.worker.owner)
                else -> error("invalid test operation")
            }

        internal fun longAt(
            bytes: ByteArray,
            offset: Long,
        ): Long = MemorySegment.ofArray(bytes).get(JAVA_LONG.withByteAlignment(1), offset)
    }
}
