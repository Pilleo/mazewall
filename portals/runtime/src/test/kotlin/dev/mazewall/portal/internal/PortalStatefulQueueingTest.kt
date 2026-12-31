package dev.mazewall.portal.internal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalRuntimeConfig
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalServiceHealthState
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.PortalStateLostException
import dev.mazewall.portal.PortalWorkerProfile
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalStatefulQueueingTest {
    interface StatefulWorkService {
        fun execute(label: String): String
    }

    @Test
    fun `overlapping stateful calls serialize cleanly instead of failing immediately`() {
        val manifest = statefulManifest()
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(5_000L)),
        )
        PortalRuntime.open(config).use { runtime ->
            val enteredFirst = CountDownLatch(1)
            val releaseFirst = CountDownLatch(1)
            val activeCount = AtomicInteger()
            val maxConcurrent = AtomicInteger()
            val events = CopyOnWriteArrayList<String>()
            val delegate = object : StatefulWorkService {
                override fun execute(label: String): String {
                    val concurrent = activeCount.incrementAndGet()
                    maxConcurrent.accumulateAndGet(concurrent, ::maxOf)
                    events.add("enter:$label")
                    try {
                        if (label == "first") {
                            enteredFirst.countDown()
                            check(releaseFirst.await(5, TimeUnit.SECONDS)) { "first call was not released" }
                        }
                        return "ok:$label"
                    } finally {
                        events.add("exit:$label")
                        activeCount.decrementAndGet()
                    }
                }
            }
            val proxy = runtime.createServiceProxy(StatefulWorkService::class.java, manifest, delegate)
            Executors.newFixedThreadPool(2).use { pool ->
                try {
                    val first = pool.submit<String> { proxy.execute("first") }
                    assertTrue(enteredFirst.await(5, TimeUnit.SECONDS))
                    val secondThread = AtomicReference<Thread>()
                    val second = pool.submit<String> {
                        secondThread.set(Thread.currentThread())
                        proxy.execute("second")
                    }
                    awaitWaitingState(secondThread)
                    releaseFirst.countDown()

                    assertEquals("ok:first", first.get(5, TimeUnit.SECONDS))
                    assertEquals("ok:second", second.get(5, TimeUnit.SECONDS))
                    assertEquals(1, maxConcurrent.get())
                    assertEquals(listOf("enter:first", "exit:first", "enter:second", "exit:second"), events)
                } finally {
                    releaseFirst.countDown()
                }
            }
        }
    }

    @Test
    fun `stateful call timing out while waiting for lock fails with NOT_STARTED`() {
        val manifest = statefulManifest()
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(200L)),
        )
        PortalRuntime.open(config).use { runtime ->
            val enteredFirst = CountDownLatch(1)
            val releaseFirst = CountDownLatch(1)
            val delegate = object : StatefulWorkService {
                override fun execute(label: String): String {
                    if (label == "holder") {
                        enteredFirst.countDown()
                        check(releaseFirst.await(5, TimeUnit.SECONDS)) { "holder call was not released" }
                    }
                    return "ok:$label"
                }
            }
            val proxy = runtime.createServiceProxy(StatefulWorkService::class.java, manifest, delegate)
            Executors.newSingleThreadExecutor().use { pool ->
                try {
                    val holder = pool.submit<String> { proxy.execute("holder") }
                    assertTrue(enteredFirst.await(5, TimeUnit.SECONDS))
                    val startNanos = System.nanoTime()
                    val waiterFailure = assertFailsWith<PortalCallException> {
                        proxy.execute("waiter")
                    }
                    val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, waiterFailure.evidence)
                    assertTrue(elapsedMs >= 150L, "waiter should block until deadline, got ${elapsedMs}ms")
                    releaseFirst.countDown()
                    assertEquals("ok:holder", holder.get(5, TimeUnit.SECONDS))
                } finally {
                    releaseFirst.countDown()
                }
            }
        }
    }

    @Test
    fun `resetStatefulGroup recovers a lost group without affecting sibling groups or invalid targets`() {
        val lostManifest = statefulManifest(serviceId = "lost-svc", isolationGroup = "lost-group")
        val siblingManifest = statefulManifest(serviceId = "sibling-svc", isolationGroup = "sibling-group")
        val statelessManifest = statefulManifest(serviceId = "stateless-svc", isolationGroup = "stateless-group")
            .copy(instanceMode = PortalInstanceMode.STATELESS)
        val config = PortalRuntimeConfig(
            manifests = listOf(lostManifest, siblingManifest, statelessManifest),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(5_000L)),
        )
        PortalRuntime.open(config).use { runtime ->
            val lostDelegate = object : StatefulWorkService {
                override fun execute(label: String): String {
                    if (label == "lose") {
                        throw PortalCallException("worker lost", PortalInvocationEvidence.UNKNOWN_COMPLETION)
                    }
                    return "recovered:$label"
                }
            }
            val siblingDelegate = object : StatefulWorkService {
                override fun execute(label: String): String = "sibling:$label"
            }
            val lostProxy = runtime.createServiceProxy(StatefulWorkService::class.java, lostManifest, lostDelegate)
            val siblingProxy = runtime.createServiceProxy(StatefulWorkService::class.java, siblingManifest, siblingDelegate)

            assertFailsWith<PortalCallException> { lostProxy.execute("lose") }
            assertEquals(PortalServiceHealthState.STATE_LOST, runtime.health().first { it.isolationGroup == "lost-group" }.state)
            assertEquals("sibling:ok", siblingProxy.execute("ok"))
            assertFailsWith<PortalStateLostException> { lostProxy.execute("blocked") }

            runtime.resetStatefulGroup("lost-group")

            assertEquals(PortalServiceHealthState.AVAILABLE, runtime.health().first { it.isolationGroup == "lost-group" }.state)
            assertEquals(PortalServiceHealthState.AVAILABLE, runtime.health().first { it.isolationGroup == "sibling-group" }.state)
            assertEquals("recovered:after-reset", lostProxy.execute("after-reset"))
            assertEquals("sibling:still-open", siblingProxy.execute("still-open"))

            assertFailsWith<IllegalArgumentException> { runtime.resetStatefulGroup("unknown-group") }
            assertFailsWith<IllegalArgumentException> { runtime.resetStatefulGroup("stateless-group") }
        }
    }

    @Test
    fun `resetStatefulGroup rejects reset while an invocation is active`() {
        val manifest = statefulManifest()
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(5_000L)),
        )
        PortalRuntime.open(config).use { runtime ->
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val delegate = object : StatefulWorkService {
                override fun execute(label: String): String {
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS)) { "active call was not released" }
                    return "done:$label"
                }
            }
            val proxy = runtime.createServiceProxy(StatefulWorkService::class.java, manifest, delegate)
            Executors.newSingleThreadExecutor().use { pool ->
                try {
                    val active = pool.submit<String> { proxy.execute("busy") }
                    assertTrue(entered.await(5, TimeUnit.SECONDS))
                    val rejected = assertFailsWith<PortalCallException> {
                        runtime.resetStatefulGroup(manifest.isolationGroup)
                    }
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, rejected.evidence)
                    release.countDown()
                    assertEquals("done:busy", active.get(5, TimeUnit.SECONDS))
                } finally {
                    release.countDown()
                }
            }
        }
    }

    @Test
    fun `queued stateful proxy call propagates single remaining deadline into broker admission`() {
        val manifest = statefulManifest()
        val callTimeoutMs = 5_000L
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(callTimeoutMs)),
        )
        PortalRuntime.open(config).use { runtime ->
            val enteredFirst = CountDownLatch(1)
            val releaseFirst = CountDownLatch(1)
            val waiterRemainingMs = AtomicReference<Long>()
            val waiterDeadlineRef = AtomicReference<Deadline>()
            val admittedDeadlineRef = AtomicReference<Deadline>()
            val nestedAdmissionRejected = AtomicReference<PortalCallException>()
            val admission = PortalCallAdmission(PortalRuntimeLimits(maxAdmissions = 1, callTimeout = java.time.Duration.ofMillis(callTimeoutMs)))
            val delegate = object : StatefulWorkService {
                override fun execute(label: String): String {
                    if (label == "holder") {
                        enteredFirst.countDown()
                        check(releaseFirst.await(5, TimeUnit.SECONDS)) { "holder call was not released" }
                        return "ok:holder"
                    }
                    val propagated = requireNotNull(PortalCallDeadline.currentOrNull()) {
                        "proxy must bind PortalCallDeadline for downstream broker RPC"
                    }
                    waiterDeadlineRef.set(propagated)
                    waiterRemainingMs.set(propagated.remainingMillis().toLong())
                    admission.withAdmission(0, 0, null) { effective ->
                        admittedDeadlineRef.set(effective)
                        nestedAdmissionRejected.set(
                            assertFailsWith<PortalCallException> {
                                admission.enter(0, 0).close()
                            },
                        )
                    }
                    return "ok:$label"
                }
            }
            val proxy = runtime.createServiceProxy(StatefulWorkService::class.java, manifest, delegate)
            Executors.newFixedThreadPool(2).use { pool ->
                try {
                    val holder = pool.submit<String> { proxy.execute("holder") }
                    assertTrue(enteredFirst.await(5, TimeUnit.SECONDS))
                    val waiterThread = AtomicReference<Thread>()
                    val waiter = pool.submit<String> {
                        waiterThread.set(Thread.currentThread())
                        proxy.execute("waiter")
                    }
                    awaitWaitingState(waiterThread)
                    val waitPause = CountDownLatch(1)
                    if (waitPause.await(150L, TimeUnit.MILLISECONDS)) error("unexpected countdown")
                    releaseFirst.countDown()

                    assertEquals("ok:holder", holder.get(5, TimeUnit.SECONDS))
                    assertEquals("ok:waiter", waiter.get(5, TimeUnit.SECONDS))
                    assertEquals(waiterDeadlineRef.get(), admittedDeadlineRef.get())
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, nestedAdmissionRejected.get()?.evidence)
                    val remaining = requireNotNull(waiterRemainingMs.get())
                    assertTrue(remaining < callTimeoutMs - 100L, "expected deadline reduced by lock wait, got ${remaining}ms")
                } finally {
                    releaseFirst.countDown()
                }
            }
        }
    }

    private fun awaitWaitingState(threadRef: AtomicReference<Thread>) {
        val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        val pause = CountDownLatch(1)
        while (System.nanoTime() < deadlineNanos) {
            val state = threadRef.get()?.state
            if (state == Thread.State.TIMED_WAITING || state == Thread.State.WAITING) return
            if (pause.await(5L, TimeUnit.MILLISECONDS)) return
        }
        error("second stateful caller did not wait on the fair lock within 5s")
    }

    private fun statefulManifest(
        serviceId: String = "stateful-work",
        isolationGroup: String = "stateful-group",
    ): PortalServiceManifest =
        PortalServiceManifest(
            serviceId = PortalServiceId(serviceId),
            contractName = StatefulWorkService::class.java.name,
            implementationName = "fixture.StatefulWorkImpl",
            dispatcherName = "fixture.StatefulWorkPortalDispatcher",
            schemaId = "schema",
            isolationGroup = isolationGroup,
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            policyProfile = "restricted",
            workerArtifact = "worker",
        )
}
