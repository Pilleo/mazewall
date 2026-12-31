package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalBrokerOwnership
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PortalWarmUpIntegrationTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `warm up validates all selectors and reuses the actual ready worker for bindings`() {
        val secondId = PortalServiceId("validated-reply-secondary")
        val fixture = validatedReplyBrokerFixture(directory, secondaryServiceId = secondId)
        val id = fixture.manifest.serviceId
        val worker = PortalRuntime.open(fixture.config).use { runtime ->
            assertTrue(runtime.warmUp(emptyList()).isEmpty())
            assertFailsWith<PortalIsolationException> { runtime.warmUp(listOf(id.value, "missing")) }
            val before = runtime.health().single()
            assertEquals(PortalWorkerLifecycleState.NOT_STARTED, before.lastWorkerLifecycle.state)

            val warmed = runtime.warmUp(listOf(id.value, secondId.value, id.value)).single()
            assertEquals(PortalWorkerLifecycleState.STARTED, warmed.lastWorkerLifecycle.state)
            val pid = warmed.workerPids.single()
            assertEquals(listOf(pid), runtime.warmUp().single().workerPids)
            val service = runtime.get(ValidatedReplyService::class.java, id)
            assertEquals("pid=$pid,calls=1,mode=warm-up", service.call("warm-up"))
            ProcessHandle.of(pid).orElseThrow()
        }
        worker.onExit().get(5, TimeUnit.SECONDS)
        assertFalse(worker.isAlive)
    }

    @Test
    fun `close joins held warm up and retires its provisional worker`() {
        val launch = HeldSecondLaunch()
        val fixture = validatedReplyBrokerFixture(
            directory,
            limits = PortalRuntimeLimits(workers = 2),
            launchProfiles = mapOf("restricted" to launch.profile),
        )
        val id = fixture.manifest.serviceId
        PortalRuntime.open(fixture.config).use { runtime ->
            Executors.newFixedThreadPool(2).use { threads ->
                val warmUp = threads.submit(Callable { runtime.warmUp(listOf(id.value)) })
                var bindingThread: Thread? = null
                try {
                    assertTrue(launch.entered.await(10, TimeUnit.SECONDS), "second worker did not reach launch preparation")
                    val worker = launch.children().single()
                    assertTrue(worker.isAlive)
                    val health = runtime.health().single()
                    assertTrue(health.workerPids.isEmpty(), "warm-up must not publish a partial group")

                    val binding = FutureTask {
                        runtime.prepare(
                            ValidatedReplyService::class.java,
                            id,
                            PortalOperationCall<ValidatedReplyService, String, String> { service, value -> service.call(value) },
                        )
                    }
                    val joining = Thread.ofPlatform().start(binding)
                    bindingThread = joining
                    awaitCondition("binding joins the pending group") {
                        joining.state == Thread.State.WAITING &&
                            joining.stackTrace.any { it.className == PortalBrokerOwnership::class.java.name && it.methodName == "awaitReady" }
                    }
                    assertEquals(2, launch.attempts.get(), "the binding must share the same acquisition")

                    val close = threads.submit { runtime.close() }
                    worker.onExit().get(5, TimeUnit.SECONDS)
                    assertFailsWith<PortalRuntimeClosedException> { runtime.warmUp(emptyList()) }
                    assertFalse(close.isDone, "close must join the held startup")
                    launch.release.countDown()

                    val warmUpFailure = assertIs<PortalWorkerStartupException>(
                        assertFailsWith<ExecutionException> { warmUp.get(10, TimeUnit.SECONDS) }.cause,
                    )
                    val bindingFailure = assertIs<PortalWorkerStartupException>(
                        assertFailsWith<ExecutionException> { binding.get(10, TimeUnit.SECONDS) }.cause,
                    )
                    assertSame(warmUpFailure.cause, bindingFailure.cause)
                    close.get(10, TimeUnit.SECONDS)
                    assertFalse(worker.isAlive)
                    assertTrue(launch.children().isEmpty(), "workers from the rejected group must be reaped")
                    assertTrue(launch.endpointsRetired(), "both startup endpoints must be removed")
                    assertFailsWith<PortalRuntimeClosedException> { runtime.warmUp(listOf(id.value)) }
                } finally {
                    launch.release.countDown()
                    bindingThread?.join(TimeUnit.SECONDS.toMillis(10))
                }
            }
        }
    }

    private fun awaitCondition(
        description: String,
        condition: () -> Boolean,
    ) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            if (condition()) return
            Thread.sleep(5)
        }
        error("Timed out waiting for $description")
    }

    private class HeldSecondLaunch {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val attempts = AtomicInteger()
        private val endpoints = CopyOnWriteArrayList<String>()
        val profile = PortalLaunchProfile(preparation = { builder ->
            val command = builder.command()
            val mainIndex =
                command.indexOfFirst {
                    it == "dev.mazewall.portal.worker.PortalWorkerMain" ||
                        it == "dev.mazewall.portal.worker/dev.mazewall.portal.worker.PortalWorkerMain"
                }
            check(mainIndex >= 0)
            endpoints += command[mainIndex + 1]
            if (attempts.incrementAndGet() == 2) {
                entered.countDown()
                check(release.await(15, TimeUnit.SECONDS)) { "held launch was not released" }
            }
        })

        fun children(): List<ProcessHandle> =
            ProcessHandle.current().children().use { children ->
                children
                    .filter { child ->
                        val arguments = child.info().arguments().orElse(emptyArray())
                        arguments.any(endpoints::contains)
                    }.toList()
            }

        fun endpointsRetired(): Boolean = endpoints.all { Files.notExists(Path.of(it)) }
    }
}
