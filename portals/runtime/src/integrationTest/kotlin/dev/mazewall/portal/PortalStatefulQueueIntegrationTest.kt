package dev.mazewall.portal

import dev.mazewall.enforcer.api.execution.ExecutionEnd
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.SECONDS
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PortalStatefulQueueIntegrationTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `stateful bindings share one queue and one worker collaborator`() {
        val secondaryId = PortalServiceId("validated-reply-secondary")
        val fixture = validatedReplyBrokerFixture(
            directory,
            mode = PortalInstanceMode.STATEFUL_SINGLETON,
            limits = PortalRuntimeLimits(maxAdmissions = 3),
            secondaryServiceId = secondaryId,
        )
        val primaryId = fixture.manifest.serviceId
        val worker = PortalRuntime.open(fixture.config).use { runtime ->
            val health = runtime.warmUp(listOf(primaryId.value, secondaryId.value)).single()
            val pid = health.workerPids.single()
            val primary = runtime.prepare(ValidatedReplyService::class.java, primaryId, ValidatedReplyService::call)
            val secondary = runtime.prepare(SecondaryReplyService::class.java, secondaryId, SecondaryReplyService::call)
            val calls = listOf(primary.submit("first"), secondary.submit("second"), primary.submit("third"))

            assertEquals(
                listOf("pid=$pid,calls=1,mode=first", "pid=$pid,calls=2,mode=second", "pid=$pid,calls=3,mode=third"),
                calls.map { it.result().toCompletableFuture().get(10, SECONDS) },
            )
            calls.forEach { assertIs<ExecutionEnd.Finished>(it.executionEnd().toCompletableFuture().get(10, SECONDS)) }
            val secondaryService = runtime.get(SecondaryReplyService::class.java, secondaryId)
            assertEquals("entries=3,total=4", secondaryService.call("summarize:red, blue, red"))
            assertFailsWith<PortalRemoteCallException> { secondaryService.call("summarize:red,unknown") }
            assertEquals("entries=1,total=2", secondaryService.call("summarize:blue"))
            assertEquals(listOf(pid), runtime.health().single().workerPids)
            ProcessHandle.of(pid).orElseThrow()
        }
        worker.onExit().get(5, SECONDS)
        assertFalse(worker.isAlive)
    }

    @Test
    fun `different stateful groups build independent collaborators in distinct workers`() {
        val secondaryId = PortalServiceId("validated-reply-secondary")
        val fixture = validatedReplyBrokerFixture(
            directory,
            mode = PortalInstanceMode.STATEFUL_SINGLETON,
            secondaryServiceId = secondaryId,
            secondaryIsolationGroup = "secondary",
        )
        val primaryId = fixture.manifest.serviceId
        val workers = PortalRuntime.open(fixture.config).use { runtime ->
            val groups = runtime.warmUp(listOf(primaryId.value, secondaryId.value)).associateBy { it.isolationGroup }
            val primaryPid = groups.getValue(fixture.manifest.isolationGroup).workerPids.single()
            val secondaryPid = groups.getValue("secondary").workerPids.single()
            assertTrue(primaryPid != secondaryPid)
            assertEquals("pid=$primaryPid,calls=1,mode=first", runtime.get(ValidatedReplyService::class.java, primaryId).call("first"))
            assertEquals("pid=$secondaryPid,calls=1,mode=first", runtime.get(SecondaryReplyService::class.java, secondaryId).call("first"))
            listOf(primaryPid, secondaryPid).map { ProcessHandle.of(it).orElseThrow() }
        }
        workers.forEach {
            it.onExit().get(5, SECONDS)
            assertFalse(it.isAlive)
        }
    }

    @Test
    fun `stateless worker graphs retain independent state across calls`() {
        val fixture = validatedReplyBrokerFixture(directory, limits = PortalRuntimeLimits(workers = 2))
        val id = fixture.manifest.serviceId
        val workers = PortalRuntime.open(fixture.config).use { runtime ->
            val pids = runtime.warmUp(listOf(id.value)).single().workerPids
            assertEquals(2, pids.size)
            val service = runtime.get(ValidatedReplyService::class.java, id)
            assertEquals(pids.map { "pid=$it,calls=1,mode=first" }.toSet(), callBothWorkers(service, "first"))
            assertEquals(pids.map { "pid=$it,calls=2,mode=second" }.toSet(), callBothWorkers(service, "second"))
            val health = runtime.health().single()
            assertEquals(pids.toSet(), health.workerPids.toSet())
            pids.map { ProcessHandle.of(it).orElseThrow() }
        }
        workers.forEach {
            it.onExit().get(5, SECONDS)
            assertFalse(it.isAlive)
        }
    }

    private fun callBothWorkers(
        service: ValidatedReplyService,
        mode: String,
    ): Set<String> {
        val entered = CountDownLatch(2)
        val release = CountDownLatch(1)
        val calls = List(2) {
            CompletableFuture.supplyAsync {
                ValidatedReplyServicePortalStub.holdReplyWhile({
                    entered.countDown()
                    check(release.await(10, SECONDS)) { "held worker reply was not released" }
                }) { service.call(mode) }
            }
        }
        try {
            assertTrue(entered.await(10, SECONDS), "both calls must hold distinct worker checkouts")
        } finally {
            release.countDown()
        }
        return calls.map { it.get(10, SECONDS) }.toSet()
    }
}
