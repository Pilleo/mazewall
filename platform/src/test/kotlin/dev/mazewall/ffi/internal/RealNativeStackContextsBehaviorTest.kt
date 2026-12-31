package dev.mazewall.ffi.internal

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeStackContexts
import dev.mazewall.ffi.internal.RealNativeStackContextsTest.Companion.adapter
import dev.mazewall.ffi.internal.RealNativeStackContextsTest.Companion.longAt
import dev.mazewall.ffi.internal.RealNativeStackContextsTest.Companion.operation
import dev.mazewall.ffi.internal.RealNativeStackContextsTest.Companion.task
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.lifecycle.Tid
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG
import java.nio.file.Path
import java.util.Optional
import java.util.concurrent.atomic.AtomicReference

class RealNativeStackContextsBehaviorTest {
    @Test
    fun `terminated worker task receipt cannot be recovered by another thread`() {
        val transport = RealNativeStackContextsTransport()
        val fatal = LinkageError("after validated begin")
        val contexts = adapter(transport, afterValidated = { if (it == 4) throw fatal })
        val receipt = AtomicReference<TaskBeginReceipt>()
        val workerFailure = AtomicReference<Throwable>()
        val worker = Thread.ofPlatform().unstarted {
            try {
                val owner = task(contexts).worker
                val retained = contexts.prepareTaskReceipt(owner)
                receipt.set(retained)
                assertSame(fatal, assertThrows<LinkageError> { contexts.beginCurrent(owner, retained) })
            } catch (failure: Throwable) {
                workerFailure.set(failure)
            }
        }
        worker.start()
        worker.join(5000)
        assertFalse(worker.isAlive)
        assertNull(workerFailure.get())
        assertThrows<IllegalArgumentException> { contexts.recoverTask(receipt.get()) }
        assertEquals(listOf(4), transport.operations)
    }

    @Test
    fun `terminated worker receipt recovery publishes one owner and one ready across concurrent callers`() {
        repeat(100) {
            val transport = RealNativeStackContextsTransport()
            val fatal = LinkageError("after validated register")
            val contexts = adapter(transport, afterValidated = { if (it == 3) throw fatal })
            val retained = AtomicReference<WorkerRegistrationReceipt>()
            val workerFailure = AtomicReference<Throwable>()
            val worker = Thread.ofPlatform().unstarted {
                try {
                    val owner = task(contexts).worker.owner
                    val receipt = contexts.prepareWorkerReceipt(owner)
                    retained.set(receipt)
                    assertSame(fatal, assertThrows<LinkageError> { contexts.registerCurrent(owner, receipt) })
                } catch (failure: Throwable) {
                    workerFailure.set(failure)
                }
            }
            worker.start()
            worker.join(5000)
            assertFalse(worker.isAlive)
            assertEquals(Thread.State.TERMINATED, worker.state)
            assertNull(workerFailure.get())
            val start = java.util.concurrent.CountDownLatch(1)
            val ready = java.util.concurrent.CountDownLatch(2)
            val values = Array(2) { AtomicReference<LiveSetup<WorkerOwner>>() }
            val failures = Array(2) { AtomicReference<Throwable>() }
            val callers = (0..1).map { index ->
                Thread
                    .ofPlatform()
                    .unstarted {
                        ready.countDown()
                        try {
                            assertTrue(start.await(5, java.util.concurrent.TimeUnit.SECONDS))
                            values[index].set(contexts.recoverWorker(retained.get()))
                        } catch (failure: Throwable) {
                            failures[index].set(failure)
                        }
                    }.also { it.start() }
            }
            try {
                assertTrue(ready.await(5, java.util.concurrent.TimeUnit.SECONDS))
            } finally {
                start.countDown()
            }
            callers.forEach {
                it.join(5000)
                assertFalse(it.isAlive)
            }
            failures.forEach { assertNull(it.get()) }
            assertSame(values[0].get(), values[1].get())
            assertSame((values[0].get() as LiveSetup.Ready).value, (values[1].get() as LiveSetup.Ready).value)
            assertEquals(listOf(3), transport.operations)
        }
    }

    @Test
    fun `concurrent malformed attached receipts preserve each cause and invalidate once`() {
        val transport = RealNativeStackContextsTransport().apply {
            receiptMutation = 40L
            registerBarrier = java.util.concurrent.CyclicBarrier(2)
        }
        val contexts = adapter(transport)
        val owner = task(contexts).worker.owner
        val results = Array(2) { AtomicReference<LiveSetup<WorkerOwner>>() }
        val failures = Array(2) { AtomicReference<Throwable>() }
        val threads = (0..1).map { index ->
            Thread
                .ofPlatform()
                .unstarted {
                    try {
                        val receipt = contexts.prepareWorkerReceipt(owner)
                        results[index].set(contexts.registerCurrent(owner, receipt))
                    } catch (failure: Throwable) {
                        failures[index].set(failure)
                    }
                }.also { it.start() }
        }
        threads.forEach {
            it.join(5000)
            assertFalse(it.isAlive)
        }
        failures.forEach { assertNull(it.get()) }
        val first = (results[0].get() as LiveSetup.Refused).failure
        val second = (results[1].get() as LiveSetup.Refused).failure
        assertEquals(LiveFailureReason.Malformed, first.reason)
        assertEquals(LiveFailureReason.Malformed, second.reason)
        assertNotNull(first.cause)
        assertNotNull(second.cause)
        assertNotSame(first.cause, second.cause)
        assertEquals(1, transport.operations.count { it == 6 })
    }

    @Test
    fun `attached receipt validates every native receipt field for both operations`() {
        for (op in listOf(3, 4)) {
            for (offset in listOf(0L, 4L, 8L, 12L, 16L, 24L, 32L, 40L, 48L, 56L, 64L, 72L, 76L, 80L, 84L)) {
                val transport = RealNativeStackContextsTransport().apply { receiptMutation = offset }
                val contexts = adapter(transport)
                val worker = task(contexts).worker
                if (op == 3) {
                    val receipt = contexts.prepareWorkerReceipt(worker.owner)
                    val refused = contexts.registerCurrent(worker.owner, receipt) as LiveSetup.Refused
                    assertEquals(LiveFailureReason.Malformed, refused.failure.reason, "op=$op offset=$offset")
                    assertThrows<IllegalArgumentException> { contexts.recoverWorker(receipt) }
                } else {
                    val receipt = contexts.prepareTaskReceipt(worker)
                    val refused = contexts.beginCurrent(worker, receipt) as LiveSetup.Refused
                    assertEquals(LiveFailureReason.Malformed, refused.failure.reason, "op=$op offset=$offset")
                    assertThrows<IllegalArgumentException> { contexts.recoverTask(receipt) }
                }
                assertEquals(1, transport.operations.count { it == op })
            }
        }
    }

    @Test
    fun `mutated lifecycle request leaves attached receipt unverified and never replays`() {
        val transport = RealNativeStackContextsTransport().apply { mutateLifecycleRequest = true }
        val contexts = adapter(transport)
        val owner = task(contexts).worker.owner
        val receipt = contexts.prepareWorkerReceipt(owner)
        val refused = contexts.registerCurrent(owner, receipt) as LiveSetup.Refused
        assertEquals(LiveFailureReason.Malformed, refused.failure.reason)
        assertThrows<IllegalArgumentException> { contexts.recoverWorker(receipt) }
        assertThrows<IllegalArgumentException> { contexts.registerCurrent(owner, receipt) }
        assertEquals(1, transport.operations.count { it == 3 })
    }

    @Test
    fun `worker preparation fatal remains unknown and never starts or retries lifecycle`() {
        val fatal = LinkageError("JVMTI preparation")
        val transport = RealNativeStackContextsTransport().apply { prepareWorkerFailure = fatal }
        val contexts = adapter(transport)
        val owner = task(contexts).worker.owner
        val receipt = contexts.prepareWorkerReceipt(owner)
        assertSame(fatal, assertThrows<LinkageError> { contexts.registerCurrent(owner, receipt) })
        assertThrows<IllegalArgumentException> { contexts.recoverWorker(receipt) }
        assertThrows<IllegalArgumentException> { contexts.registerCurrent(owner, receipt) }
        assertTrue(transport.operations.isEmpty())
        assertEquals(listOf("prepare"), transport.bridgeCalls)
    }

    @Test
    fun `downcall fatal leaves attached owner unknown and never replays`() {
        val transport = RealNativeStackContextsTransport()
        val fatal = LinkageError("lost lifecycle receipt")
        transport.lifecycleFailure = fatal
        val contexts = adapter(transport)
        val owner = task(contexts).worker.owner
        val receipt = contexts.prepareWorkerReceipt(owner)
        assertSame(fatal, assertThrows<LinkageError> { contexts.registerCurrent(owner, receipt) })
        assertThrows<IllegalArgumentException> { contexts.recoverWorker(receipt) }
        assertThrows<IllegalArgumentException> { contexts.registerCurrent(owner, receipt) }
        assertEquals(listOf(3), transport.operations)
    }

    @Test
    fun `attached task rejects an actual different native thread before Begin`() {
        val transport = RealNativeStackContextsTransport()
        val engine = MockNativeEngine().apply { process.tid = Tid(43) }
        val contexts = adapter(transport, engine)
        val worker = task(contexts).worker
        assertThrows<IllegalArgumentException> { contexts.prepareTaskReceipt(worker) }
        assertTrue(transport.operations.isEmpty())
    }

    @Test
    fun `attached malformed and refused responses never recover a token or replay`() {
        for (malformed in listOf(false, true)) {
            val transport = RealNativeStackContextsTransport()
            val contexts = adapter(transport)
            val owner = task(contexts).worker.owner
            val receipt = contexts.prepareWorkerReceipt(owner)
            if (malformed) {
                transport.receiptMutation = 40L
            } else {
                transport.lifecycleStatus = 3
                transport.lifecycleReason = 7
            }
            assertTrue(contexts.registerCurrent(owner, receipt) is LiveSetup.Refused)
            assertThrows<IllegalArgumentException> { contexts.recoverWorker(receipt) }
            assertThrows<IllegalArgumentException> { contexts.registerCurrent(owner, receipt) }
            assertEquals(1, transport.operations.count { it == 3 })
        }
    }

    @Test
    fun `attached receipt rejects foreign capability and original caller cannot replay`() {
        val transport = RealNativeStackContextsTransport()
        val contexts = adapter(transport)
        val other = adapter(RealNativeStackContextsTransport())
        val owner = task(contexts).worker.owner
        val receipt = contexts.prepareWorkerReceipt(owner)
        assertThrows<IllegalArgumentException> { other.registerCurrent(owner, receipt) }
        assertTrue(transport.operations.isEmpty())
        assertTrue(contexts.registerCurrent(owner, receipt) is LiveSetup.Ready)
        assertThrows<IllegalArgumentException> { contexts.registerCurrent(owner, receipt) }
        assertEquals(listOf(3), transport.operations)
    }

    @Test
    fun `validated worker receipt survives exact fatal before wrapper allocation`() {
        val transport = RealNativeStackContextsTransport()
        val fatal = LinkageError("after validated register")
        val contexts = adapter(transport, afterValidated = { if (it == 3) throw fatal })
        val owner = task(contexts).worker.owner
        val receipt = contexts.prepareWorkerReceipt(owner)
        assertSame(fatal, assertThrows<LinkageError> { contexts.registerCurrent(owner, receipt) })
        val recovered = (contexts.recoverWorker(receipt) as LiveSetup.Ready).value
        assertSame(owner, recovered.owner)
        assertSame(recovered, (contexts.recoverWorker(receipt) as LiveSetup.Ready).value)
        assertEquals(listOf(3), transport.operations)
    }

    @Test
    fun `validated task receipt survives exact fatal before wrapper allocation`() {
        val transport = RealNativeStackContextsTransport()
        val fatal = LinkageError("after validated begin")
        val contexts = adapter(transport, afterValidated = { if (it == 4) throw fatal })
        val worker = task(contexts).worker
        val receipt = contexts.prepareTaskReceipt(worker)
        assertSame(fatal, assertThrows<LinkageError> { contexts.beginCurrent(worker, receipt) })
        val recovered = (contexts.recoverTask(receipt) as LiveSetup.Ready).value
        assertSame(worker, recovered.worker)
        assertSame(recovered, (contexts.recoverTask(receipt) as LiveSetup.Ready).value)
        assertEquals(LiveCompletion.Complete, contexts.endCurrent(recovered))
        assertEquals(listOf(4, 5), transport.operations)
    }

    @Test
    fun `attached worker and task receipts recover the exact successful owners without replay`() {
        val transport = RealNativeStackContextsTransport()
        val contexts = adapter(transport)
        val owner = task(contexts).worker.owner
        val receipt = contexts.prepareWorkerReceipt(owner)
        val worker = (contexts.registerCurrent(owner, receipt) as LiveSetup.Ready).value
        assertSame(worker, (contexts.recoverWorker(receipt) as LiveSetup.Ready).value)
        val taskReceipt = contexts.prepareTaskReceipt(worker)
        val lease = (contexts.beginCurrent(worker, taskReceipt) as LiveSetup.Ready).value
        assertSame(lease, (contexts.recoverTask(taskReceipt) as LiveSetup.Ready).value)
        assertEquals(listOf(3, 4), transport.operations)
    }

    @Test
    fun `each operation encodes only canonical required fields and zeroes every unused byte`() {
        for (op in 0..8) {
            val fixture = RealNativeStackContextsTransport()
            val contexts = adapter(fixture)
            operation(op, contexts, task(contexts))
            val request = if (op == 0) fixture.copyRequest!! else fixture.requests.first()
            val expected = ByteArray(88)
            val bytes = MemorySegment.ofArray(expected)
            for ((offset, value) in listOf(0L to 1, 4L to 88, 8L to op, 72L to 41)) bytes.set(JAVA_INT.withByteAlignment(1), offset, value)
            bytes.set(JAVA_LONG.withByteAlignment(1), 16, -1)
            bytes.set(JAVA_LONG.withByteAlignment(1), 24, Long.MIN_VALUE)
            if (op != 1) bytes.set(JAVA_LONG.withByteAlignment(1), 32, 2)
            if (op in listOf(0, 4, 5, 7)) bytes.set(JAVA_LONG.withByteAlignment(1), 40, 4)
            if (op in listOf(0, 5)) bytes.set(JAVA_LONG.withByteAlignment(1), 48, 5)
            if (op in listOf(0, 2, 3, 4, 5, 7)) bytes.set(JAVA_LONG.withByteAlignment(1), 56, 3)
            if (op in listOf(0, 3, 4, 5, 7)) bytes.set(JAVA_INT.withByteAlignment(1), 76, 42)
            if (op == 1) bytes.set(JAVA_INT.withByteAlignment(1), 80, 1)
            assertArrayEquals(expected, request, "op=$op")
        }
    }

    @Test
    fun `every operation accepts only its canonical status reason pairs`() {
        val common = setOf(0 to 0, 6 to 16, 5 to 13, 8 to 18)
        val readiness = setOf(5 to 11, 5 to 12, 5 to 19)
        val stale = setOf(4 to 8, 4 to 9, 4 to 10, 4 to 20)
        val rows = listOf(
            common + readiness + stale + setOf(3 to 7, 7 to 15, 1 to 1, 1 to 2, 2 to 3, 2 to 4, 2 to 5, 2 to 6),
            common + readiness + setOf(3 to 7, 4 to 10, 7 to 14, 7 to 15),
            common + readiness + stale + setOf(3 to 7, 7 to 15),
            common + readiness + stale + setOf(3 to 7, 7 to 14, 7 to 15),
            common + stale + setOf(3 to 7, 7 to 15),
            common + setOf(4 to 8, 3 to 7),
            common + setOf(4 to 8),
            common + setOf(3 to 7, 4 to 8, 3 to 21),
            common + setOf(3 to 7, 4 to 8, 3 to 22),
        )
        for (op in 0..8) {
            for (status in (0..8).toList() + listOf(99, Int.MIN_VALUE)) {
                for (reason in 0..23) {
                    val transport = RealNativeStackContextsTransport()
                    transport.lifecycleStatus = status
                    transport.lifecycleReason = reason
                    transport.copyStatus = status
                    transport.copyReason = reason
                    val adapter = adapter(transport)
                    val result = operation(op, adapter, task(adapter))
                    val malformed = when (result) {
                        is LiveRead.Incomplete -> result.reason == LiveIncompleteReason.MalformedNativeResult
                        is LiveSetup.Refused -> result.failure.reason == LiveFailureReason.Malformed && result.failure.status == LiveFailureStatus.InternalFailure
                        is LiveCompletion.Refused -> result.failure.reason == LiveFailureReason.Malformed && result.failure.status == LiveFailureStatus.InternalFailure
                        else -> false
                    }
                    assertEquals((status to reason) !in rows[op], malformed, "op=$op status=$status reason=$reason result=$result")
                }
            }
        }
    }

    @Test
    fun `all snapshot structural families fail closed and invalidate captured identity`() {
        val mutations = listOf<Pair<Long, Long>>(
            0L to 0,
            4L to 2151,
            4L to 2153,
            8L to 99,
            12L to 1,
            16L to 0,
            16L to 1,
            24L to 0,
            24L to 1,
            32L to 0,
            32L to (1L shl 60),
            40L to 5,
            48L to 6,
            56L to 4,
            64L to 0,
            64L to (1L shl 60),
            64L to Long.MAX_VALUE,
            72L to 1,
            80L to 0,
            80L to (1L shl 60),
            88L to 0,
            88L to -1,
            92L to 0,
            92L to -1,
            96L to 0,
            96L to 3,
            100L to 0,
            100L to 129,
            104L to 0,
            104L to 99,
            104L to (1L shl 60),
            120L to 1,
            128L to 1,
            2144L to 1,
        )
        val ints = setOf(0L, 4L, 8L, 12L, 88L, 92L, 96L, 100L)
        for ((offset, value) in mutations) {
            val fixture = RealNativeStackContextsTransport()
            val bytes = MemorySegment.ofArray(fixture.record)
            if (offset in ints) bytes.set(JAVA_INT.withByteAlignment(1), offset, value.toInt()) else bytes.set(JAVA_LONG.withByteAlignment(1), offset, value)
            val adapter = adapter(fixture)
            assertEquals(LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult), adapter.copy(task(adapter)), "$offset=$value")
            assertEquals(listOf(6), fixture.operations)
            assertEquals(-1L, longAt(fixture.requests.single(), 16))
            assertEquals(2L, longAt(fixture.requests.single(), 32))
        }
    }

    @Test
    fun `expected invocation binding mask and all 128 signed frames are checked`() {
        val fixture = RealNativeStackContextsTransport()
        val adapter = adapter(fixture)
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult), adapter.copy(task(adapter), InvocationId(10)))
        val full = RealNativeStackContextsTransport()
        val bytes = MemorySegment.ofArray(full.record)
        bytes.set(JAVA_INT.withByteAlignment(1), 100, 128)
        for (index in 0 until 128) {
            bytes.set(JAVA_LONG.withByteAlignment(1), 104L + index * 16, 7)
            bytes.set(JAVA_LONG.withByteAlignment(1), 112L + index * 16, Long.MIN_VALUE + index)
        }
        val contexts = adapter(full)
        val snapshot = (contexts.copy(task(contexts), InvocationId(8)) as LiveRead.Available).snapshot
        assertEquals(128, snapshot.frames.size)
        assertEquals(Long.MIN_VALUE + 127, snapshot.frames.last().location)
        val excluded = adapter(RealNativeStackContextsTransport(), mask = 2)
        assertTrue(excluded.copy(task(excluded)) is LiveRead.Incomplete)
    }

    @Test
    fun `returned header must agree and unsuccessful payload must be entirely zero`() {
        for (offset in listOf(16L, 32L, 84L, 104L, 2151L)) {
            val fixture = RealNativeStackContextsTransport()
            fixture.copyStatus = 3
            fixture.copyReason = 7
            fixture.failedPayloadOffset = offset
            val adapter = adapter(fixture)
            assertEquals(LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult), adapter.copy(task(adapter)))
        }
        val fixture = RealNativeStackContextsTransport()
        fixture.returnStatus = Int.MIN_VALUE
        val adapter = adapter(fixture)
        assertTrue(adapter.copy(task(adapter)) is LiveRead.Incomplete)
    }

    @Test
    fun `native input mutation is structural and original request buffers close`() {
        val fixture = RealNativeStackContextsTransport()
        fixture.mutateRequest = true
        val adapter = adapter(fixture)
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult), adapter.copy(task(adapter)))
        assertFalse(fixture.lastRequest!!.scope().isAlive)
    }

    @Test
    fun `explicit mock provider is opt in and captured runtime survives a global swap`() {
        val fixture = RealNativeStackContextsTransport()
        val captured = MockNativeEngine().apply { process.tid = Tid(42) }
        val adapter = adapter(fixture, captured)
        assertSame(UnsupportedNativeStackContexts, MockNativeEngine().stackContextsOrUnsupported())
        assertSame(adapter, MockNativeStackContexts(adapter).stackContextsOrUnsupported())
        val previous = LinuxNative.engineIdentity as NativeEngine
        try {
            LinuxNative.setEngine(MockNativeEngine().apply { process.tid = Tid(999) })
            val worker = (adapter.registerCurrent(task(adapter).worker.owner) as LiveSetup.Ready).value
            assertEquals(Tid(42), worker.tid)
            assertSame(adapter, worker.owner.capability)
        } finally {
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `captured non-real runtime refuses before JNI or path lookup`() {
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
        )
        val previous = LinuxNative.engineIdentity as NativeEngine
        try {
            LinuxNative.setEngine(MockNativeEngine())
            val captured = LinuxNative.snapshot()
            LinuxNative.setEngine(RealNativeEngine)
            val contexts = RealNativeStackContexts.bootstrap(Path.of("/no-such-live-agent.so"), identity, captured)
            val failure = (contexts.reserve(WorkerCapacity(1)) as LiveSetup.Refused).failure
            assertEquals(LiveFailureStatus.Unsupported, failure.status)
            assertEquals(LiveFailureReason.RuntimeMismatch, failure.reason)
            val typed = RealNativeStackContexts.bootstrapChecked(Path.of("/no-such-live-agent.so"), identity, captured)
            assertTrue(typed is RealNativeStackContexts.BootstrapResult.Refused)
            typed as RealNativeStackContexts.BootstrapResult.Refused
            assertEquals(LiveFailureStatus.Unsupported, typed.failure.status)
            assertEquals(LiveFailureReason.RuntimeMismatch, typed.failure.reason)
        } finally {
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `captured real runtime ignores ambient mock`() {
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
        )
        val previous = LinuxNative.engineIdentity as NativeEngine
        try {
            LinuxNative.setEngine(RealNativeEngine)
            val captured = LinuxNative.snapshot()
            LinuxNative.setEngine(MockNativeEngine())
            val contexts = RealNativeStackContexts.bootstrap(Path.of("/no-such-live-agent.so"), identity, captured)
            val failure = (contexts.reserve(WorkerCapacity(1)) as LiveSetup.Refused).failure
            assertEquals(LiveFailureStatus.Unsupported, failure.status)
            assertEquals(LiveFailureReason.MissingBinding, failure.reason)
            assertTrue(failure.cause is UnsatisfiedLinkError)
            val typed = RealNativeStackContexts.bootstrapChecked(Path.of("/no-such-live-agent.so"), identity, captured)
            assertTrue(typed is RealNativeStackContexts.BootstrapResult.Refused)
            typed as RealNativeStackContexts.BootstrapResult.Refused
            assertEquals(LiveFailureStatus.Unsupported, typed.failure.status)
            assertEquals(LiveFailureReason.MissingBinding, typed.failure.reason)
            assertTrue(typed.failure.cause is UnsatisfiedLinkError)
        } finally {
            LinuxNative.setEngine(previous)
        }
    }

    @Test
    fun `literal complete snapshot becomes an owned copy with signed locations`() {
        val fixture = RealNativeStackContextsTransport()
        val adapter = adapter(fixture)
        val task = task(adapter)
        val result = adapter.copy(task) as LiveRead.Available
        assertSame(task, result.snapshot.task)
        assertEquals(listOf(LiveFrame(MethodToken(7), -1)), result.snapshot.frames)
        assertEquals(InvocationId(8), result.snapshot.invocation)
        assertEquals(PublicationId(9), result.snapshot.publication)
        assertFalse(fixture.lastOutput!!.scope().isAlive)
        fixture.record.fill(0)
        assertEquals(
            -1L,
            result.snapshot.frames
            .single()
            .location,
        )
    }

    @Test
    fun `malformed copy latches fresh authority and invalidates only captured known owner`() {
        val fixture = RealNativeStackContextsTransport()
        fixture.record[100] = 0
        val adapter = adapter(fixture)
        val task = task(adapter)
        assertEquals(LiveRead.Incomplete(LiveIncompleteReason.MalformedNativeResult), adapter.copy(task))
        assertEquals(listOf(6), fixture.operations)
        assertEquals(LiveFailureReason.Malformed, (adapter.reserve(WorkerCapacity(1)) as LiveSetup.Refused).failure.reason)
        assertEquals(LiveCompletion.Complete, adapter.retireInstallation(task.worker.owner))
        assertEquals(listOf(6, 8), fixture.operations)
    }

    @Test
    fun `busy cleanup keeps original owner and forwards next Begin to native authority without retry`() {
        val fixture = RealNativeStackContextsTransport()
        val adapter = adapter(fixture)
        val task = task(adapter)
        fixture.lifecycleStatus = 3
        fixture.lifecycleReason = 7
        assertEquals(LiveCompletion.Pending(LivePendingReason.SlotContended), adapter.endCurrent(task))
        assertEquals(LiveFailureStatus.Busy, (adapter.beginCurrent(task.worker) as LiveSetup.Refused).failure.status)
        fixture.lifecycleStatus = 0
        fixture.lifecycleReason = 0
        assertEquals(LiveCompletion.Complete, adapter.endCurrent(task))
        assertEquals(listOf(5, 4, 5), fixture.operations)
        assertSame(adapter, task.worker.owner.capability)
    }

    @Test
    fun `matchLiveArguments encodes both open variants closes confined arena and preserves exact bits`() {
        for (binding in listOf(LiveBinding.Open0, LiveBinding.Openat0)) {
            for (expectedMatchStatus in listOf(0, 1)) {
                val fixture = RealNativeStackContextsTransport().apply {
                    matchStatus = expectedMatchStatus
                    record[96] = if (binding == LiveBinding.Open0) 1 else 2
                }
                val contexts = adapter(fixture)
                val task = task(contexts)
                val snapshot = (contexts.copy(task) as LiveRead.Available).snapshot
                val pathBits = Long.MIN_VALUE xor 0x123456789abcdef0L
                val flagsBits = 0x80088000.toInt()
                val modeBits = -1
                val dirfdBits = -100
                val arguments =
                    if (binding == LiveBinding.Open0) {
                        LiveMatchArguments.Open0(pathBits, flagsBits, modeBits)
                    } else {
                        LiveMatchArguments.Openat0(dirfdBits, pathBits, flagsBits, modeBits)
                    }
                val result = matchLiveArguments(task, snapshot, arguments)
                assertEquals(if (expectedMatchStatus == 1) LiveArgumentMatch.Match else LiveArgumentMatch.Unavailable, result)
                assertEquals(1, fixture.matchCalls)
                assertFalse(fixture.lastMatchOutput!!.scope().isAlive)
                val encoded = MemorySegment.ofArray(requireNotNull(fixture.matchRequestBytes))
                val intAlign1 = JAVA_INT.withByteAlignment(1)
                val longAlign1 = JAVA_LONG.withByteAlignment(1)
                assertEquals(1, encoded.get(intAlign1, 0))
                assertEquals(88, encoded.get(intAlign1, 4))
                assertEquals(0, encoded.get(intAlign1, 8))
                assertEquals(-1L, encoded.get(longAlign1, 16))
                assertEquals(Long.MIN_VALUE, encoded.get(longAlign1, 24))
                assertEquals(2L, encoded.get(longAlign1, 32))
                assertEquals(4L, encoded.get(longAlign1, 40))
                assertEquals(5L, encoded.get(longAlign1, 48))
                assertEquals(3L, encoded.get(longAlign1, 56))
                assertEquals(8L, encoded.get(longAlign1, 64))
                assertEquals(41, encoded.get(intAlign1, 72))
                assertEquals(42, encoded.get(intAlign1, 76))
                assertEquals(9L, encoded.get(longAlign1, 88))
                assertEquals(if (binding == LiveBinding.Open0) 1 else 2, encoded.get(intAlign1, 96))
                assertEquals(flagsBits, encoded.get(intAlign1, 100))
                assertEquals(modeBits, encoded.get(intAlign1, 104))
                assertEquals(if (binding == LiveBinding.Open0) 0 else dirfdBits, encoded.get(intAlign1, 108))
                assertEquals(pathBits, encoded.get(longAlign1, 112))
                assertEquals(0L, encoded.get(longAlign1, 120))
            }
        }
    }

    @Test
    fun `matchLiveArguments rejects owner lease snapshot and variant mismatches with zero downcalls`() {
        val fixture = RealNativeStackContextsTransport()
        val first = adapter(fixture)
        val second = adapter(fixture)
        val task = task(first)
        val copiedLease = TaskLease(task.worker, task.task)
        val foreignTask = task(second)
        val snapshot = (first.copy(task) as LiveRead.Available).snapshot
        val open0 = LiveMatchArguments.Open0(0x1000L, 0, 0)
        val openat0 = LiveMatchArguments.Openat0(-100, 0x1000L, 0, 0)

        assertEquals(LiveArgumentMatch.Unavailable, matchLiveArguments(copiedLease, snapshot, open0))
        assertEquals(LiveArgumentMatch.Unavailable, matchLiveArguments(foreignTask, snapshot, open0))
        assertEquals(LiveArgumentMatch.Unavailable, matchLiveArguments(task, snapshot, openat0))
        assertEquals(
            LiveArgumentMatch.Unavailable,
            (second as NativeStackArgumentMatcher).matchArguments(task, snapshot, open0),
        )
        assertEquals(0, fixture.matchCalls)
    }

    @Test
    fun `absent optional match symbol keeps v1 working and refuses present binding failures`() {
        val fixture = RealNativeStackContextsTransport()
        val adapter = adapter(fixture, includeMatchArguments = false)
        val task = task(adapter)
        val snapshot = (adapter.copy(task) as LiveRead.Available).snapshot
        assertEquals(LiveArgumentMatch.Unsupported, matchLiveArguments(task, snapshot, LiveMatchArguments.Open0(1L, 0, 0)))
        assertEquals(0, fixture.matchCalls)
        assertEquals(LiveCompletion.Complete, adapter.endCurrent(task))

        val absentLookup = SymbolLookup { Optional.empty() }
        assertNull(RealNativeStackContexts.resolveOptionalMatchHandle(absentLookup) { _, _ -> error("unexpected bind") })

        val presentLookup = SymbolLookup { name ->
            if (name == "mazewall_live_match_arguments_v1") Optional.of(MemorySegment.ofAddress(4096)) else Optional.empty()
        }
        val expected = UnsatisfiedLinkError("cannot bind match symbol")
        val thrown = assertThrows<UnsatisfiedLinkError> {
            RealNativeStackContexts.resolveOptionalMatchHandle(presentLookup) { _, _ -> throw expected }
        }
        assertSame(expected, thrown)
    }

    @Test
    fun `matchLiveArguments encodes PathDigest defensively at offset 128 for bindings 3 to 5`() {
        val pairs =
            listOf(
                LiveBinding.FisOpen0 to 3,
                LiveBinding.FosOpen0 to 4,
                LiveBinding.RafOpen0 to 5,
            )
        for ((binding, wireBinding) in pairs) {
            val sourceDigest = ByteArray(32) { i -> (wireBinding * 16 + i).toByte() }
            val expectedDigest = sourceDigest.copyOf()
            val arguments = LiveMatchArguments.PathDigest(binding, sourceDigest, 0x241, 0x1b6)
            sourceDigest[0] = (sourceDigest[0].toInt() xor 0xff).toByte()

            val fixture =
                RealNativeStackContextsTransport().apply {
                    matchStatus = 1
                    record[96] = wireBinding.toByte()
                }
            val contexts = adapter(fixture, mask = 0x1f)
            val task = task(contexts)
            val snapshot = (contexts.copy(task) as LiveRead.Available).snapshot
            assertEquals(binding, snapshot.binding)

            val result = matchLiveArguments(task, snapshot, arguments)
            assertEquals(LiveArgumentMatch.Match, result)
            val encoded = MemorySegment.ofArray(requireNotNull(fixture.matchRequestBytes))
            assertEquals(160L, encoded.byteSize())
            val intAlign1 = JAVA_INT.withByteAlignment(1)
            val longAlign1 = JAVA_LONG.withByteAlignment(1)
            assertEquals(3, encoded.get(intAlign1, 96))
            assertEquals(0x241, encoded.get(intAlign1, 100))
            assertEquals(0x1b6, encoded.get(intAlign1, 104))
            assertEquals(0, encoded.get(intAlign1, 108))
            assertEquals(0L, encoded.get(longAlign1, 112))
            assertEquals(0L, encoded.get(longAlign1, 120))
            val encodedDigest = encoded.asSlice(128L, 32L).toArray(java.lang.foreign.ValueLayout.JAVA_BYTE)
            assertArrayEquals(expectedDigest, encodedDigest)
        }
        assertThrows<IllegalArgumentException> {
            LiveMatchArguments.PathDigest(LiveBinding.Open0, ByteArray(32), 0, 0)
        }
        assertThrows<IllegalArgumentException> {
            LiveMatchArguments.PathDigest(LiveBinding.FisOpen0, ByteArray(31), 0, 0)
        }
    }
}
