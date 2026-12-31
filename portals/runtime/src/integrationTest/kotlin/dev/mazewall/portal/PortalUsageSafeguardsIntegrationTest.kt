package dev.mazewall.portal

import dev.mazewall.enforcer.api.execution.ExecutionEnd
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.SECONDS
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalUsageSafeguardsIntegrationTest {
    @Test
    fun `one runtime reuses two independently persistent stateless worker graphs`(
        @TempDir directory: Path,
    ) {
        val fixture = validatedReplyBrokerFixture(
            directory,
            limits = PortalRuntimeLimits(workers = 2, maxAdmissions = 2, callTimeout = java.time.Duration.ofMillis(20_000L)),
        )
        val children = PortalRuntime.open(fixture.config).use { runtime ->
            val acquired = runtime
                .warmUp()
                .single()
                .workerPids
                .map { ProcessHandle.of(it).orElseThrow() }
            assertEquals(2, acquired.map { it.pid() }.toSet().size)
            assertTrue(acquired.all { it.parent().orElseThrow().pid() == ProcessHandle.current().pid() })

            for (wave in 1..3) {
                val entered = CountDownLatch(2)
                val release = CountDownLatch(1)
                val bind = runtime.prepare(
                    ValidatedReplyService::class.java,
                    fixture.manifest.serviceId,
                    PortalOperationCall<ValidatedReplyService, String, String> { service, request ->
                        ValidatedReplyServicePortalStub.holdReplyWhile(
                            beforeRelease = {
                                entered.countDown()
                                check(release.await(40, SECONDS)) { "held worker reply was not released" }
                            },
                        ) { service.call(request) }
                    },
                )
                val calls = List(2) { bind.submit("wave-$wave") }
                val pending = calls.map { it.result().toCompletableFuture() }
                try {
                    val deadline = System.nanoTime() +
                        java.time.Duration
                            .ofSeconds(30)
                            .toNanos()
                    while (entered.count > 0 && System.nanoTime() < deadline) {
                        pending.firstOrNull { it.isCompletedExceptionally }?.join()
                        entered.await(200, java.util.concurrent.TimeUnit.MILLISECONDS)
                    }
                    assertTrue(entered.count == 0L, "both workers must hold a reply before either returns; completed=${pending.map { it.isDone }}")
                    assertTrue(pending.none { it.isDone })
                } finally {
                    release.countDown()
                }
                val replies = calls
                    .map { it.result().toCompletableFuture().get(10, SECONDS) }
                    .toSet()
                assertEquals(acquired.map { "pid=${it.pid()},calls=$wave,mode=wave-$wave" }.toSet(), replies)
                calls.forEach { call ->
                    assertEquals(ExecutionEnd.Finished(null), call.executionEnd().toCompletableFuture().get(10, SECONDS))
                }
                val ready = runtime
                    .health()
                    .single()
                    .workerPids
                    .toSet()
                assertEquals(acquired.map { it.pid() }.toSet(), ready)
            }
            acquired
        }
        for (child in children) {
            child.onExit().get(5, SECONDS)
            assertFalse(child.isAlive)
        }
    }
}
