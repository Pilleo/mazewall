package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.BrokerRegistries
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalRecycleCoordinator
import dev.mazewall.portal.internal.RealPortalCgroupController
import dev.mazewall.portal.internal.SlotDestroyer
import dev.mazewall.portal.internal.WorkerOwnership
import dev.mazewall.portal.internal.WorkerSlot
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalRecyclePolicyTest {
    @Test
    fun `max calls rejects non-positive values`() {
        assertFailsWith<IllegalArgumentException> { PortalRecyclePolicy.MaxCalls(0) }
        assertFailsWith<IllegalArgumentException> { PortalRecyclePolicy.MaxCalls(-3) }
        assertEquals(1, PortalRecyclePolicy.MaxCalls(1).maxCalls)
    }

    @Test
    fun `max uptime rejects zero and negative durations`() {
        assertFailsWith<IllegalArgumentException> { PortalRecyclePolicy.MaxUptime(Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { PortalRecyclePolicy.MaxUptime(Duration.ofMillis(-1)) }
        assertEquals(Duration.ofSeconds(5), PortalRecyclePolicy.MaxUptime(Duration.ofSeconds(5)).maxUptime)
    }

    @Test
    fun `tenant lease rejects zero and negative durations`() {
        assertFailsWith<IllegalArgumentException> { PortalRecyclePolicy.TenantLease(Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { PortalRecyclePolicy.TenantLease(Duration.ofNanos(-1)) }
        assertEquals(Duration.ofMinutes(1), PortalRecyclePolicy.TenantLease(Duration.ofMinutes(1)).idleTimeout)
    }

    @Test
    fun `tenant context rejects blank ids and restores nested scopes`() {
        assertNull(PortalTenantContext.currentTenant())
        assertFailsWith<IllegalArgumentException> { PortalTenantContext.withTenant("") { "unreachable" } }
        assertFailsWith<IllegalArgumentException> { PortalTenantContext.withTenant("   ") { "unreachable" } }

        val outer = PortalTenantContext.withTenant("tenant-a") {
            assertEquals("tenant-a", PortalTenantContext.currentTenant())
            val inner = PortalTenantContext.withTenant("tenant-b") {
                assertEquals("tenant-b", PortalTenantContext.currentTenant())
                "inner-ok"
            }
            assertEquals("tenant-a", PortalTenantContext.currentTenant())
            inner
        }
        assertEquals("inner-ok", outer)
        assertNull(PortalTenantContext.currentTenant())
    }

    @Test
    fun `tenant context clears binding when block throws`() {
        assertFailsWith<IllegalStateException> {
            PortalTenantContext.withTenant("tenant-err") {
                assertEquals("tenant-err", PortalTenantContext.currentTenant())
                error("boom")
            }
        }
        assertNull(PortalTenantContext.currentTenant())
    }

    @Test
    fun `runtime limits preserve recycle policy standby workers and shrink minWorkers safely across copy`() {
        val base = PortalRuntimeLimits(workers = 2)
        assertEquals(PortalRecyclePolicy.Reuse, base.recyclePolicy)
        assertEquals(0, base.standbyWorkers)
        assertEquals(2, base.minWorkers)

        val configured =
            base
                .toBuilder()
                .recyclePolicy(PortalRecyclePolicy.MaxCalls(4))
                .standbyWorkers(3)
                .build()
        assertEquals(PortalRecyclePolicy.MaxCalls(4), configured.recyclePolicy)
        assertEquals(3, configured.standbyWorkers)

        val copied = configured.copy(maxAdmissions = 128)
        assertEquals(PortalRecyclePolicy.MaxCalls(4), copied.recyclePolicy)
        assertEquals(3, copied.standbyWorkers)
        assertNotEquals(configured, copied)

        val shrunk = base.copy(workers = 1)
        assertEquals(1, shrunk.workers)
        assertEquals(1, shrunk.minWorkers)

        val elasticPreserved = PortalRuntimeLimits
            .builder()
            .workers(4)
            .minWorkers(1)
            .build()
            .copy(workers = 2)
        assertEquals(2, elasticPreserved.workers)
        assertEquals(1, elasticPreserved.minWorkers)

        val duplicate =
            PortalRuntimeLimits
                .builder()
                .workers(2)
                .recyclePolicy(PortalRecyclePolicy.MaxCalls(4))
                .standbyWorkers(3)
                .build()
        assertEquals(configured, duplicate)
        assertEquals(configured.hashCode(), duplicate.hashCode())
        assertTrue(configured.toString().contains("MaxCalls(maxCalls=4)"))
        assertTrue(configured.toString().contains("standbyWorkers=3"))

        assertFailsWith<IllegalArgumentException> { base.toBuilder().standbyWorkers(-1).build() }
        assertFailsWith<IllegalArgumentException> {
            base
            .toBuilder()
            .workers(1)
            .minWorkers(2)
            .build()
        }
    }

    @Test
    fun `tenant lease checkout fails closed when no tenant is bound`() {
        val limits =
            PortalRuntimeLimits
                .builder()
                .workers(1)
                .recyclePolicy(PortalRecyclePolicy.TenantLease(Duration.ofSeconds(10)))
                .build()
        val registries = BrokerRegistries(
            idle = ArrayBlockingQueue<WorkerSlot>(1),
            trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
            provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
            provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
            acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
            lifecycleGate = Any(),
        )
        val logger = Logger.getLogger(PortalRecyclePolicyTest::class.java.name)
        val destroyer = SlotDestroyer(
            sockets = RealSocketManager,
            cgroupController = RealPortalCgroupController,
            registries = registries,
            logger = logger,
            onRetiredLifecycle = {},
        )
        val ownership = WorkerOwnership(
            policy = PortalBrokerPolicy(),
            registries = registries,
            destroyer = destroyer,
            spawnWorkerFn = { error("spawn must not be called") },
            getLifecycle = { ProcessBrokerLifecycle.Running },
            setLifecycle = {},
            onStartedLifecycle = {},
            logger = logger,
        )
        val coordinator = PortalRecycleCoordinator(
            limits = limits,
            registries = registries,
            ownership = ownership,
            rejectFailedAdmission = {},
            spawnWorkerFn = { error("spawn must not be called") },
            getLifecycle = { ProcessBrokerLifecycle.Running },
            logger = logger,
        )
        try {
            val failure = assertFailsWith<PortalCallException> {
                coordinator.checkoutWorker(Deadline.afterMillis(500L))
            }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
        } finally {
            ownership.maintenance.shutdownNow()
        }
    }

    @Test
    fun `standby refill suppresses warning during broker shutdown while keeping warnings while running`() {
        val records = CopyOnWriteArrayList<LogRecord>()
        val logger =
            Logger.getAnonymousLogger().apply {
                useParentHandlers = false
                level = Level.ALL
                addHandler(
                    object : Handler() {
                        override fun publish(record: LogRecord) {
                            records.add(record)
                        }

                        override fun flush() = Unit

                        override fun close() = Unit
                    },
                )
            }
        val lifecycle = AtomicReference<ProcessBrokerLifecycle>(ProcessBrokerLifecycle.Running)
        val spawnEntered = CountDownLatch(1)
        val allowFail = CountDownLatch(1)
        val limits = PortalRuntimeLimits
            .builder()
            .workers(1)
            .standbyWorkers(1)
            .build()
        val registries =
            BrokerRegistries(
                idle = ArrayBlockingQueue(1),
                trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
                acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
                lifecycleGate = Any(),
            )
        val destroyer = SlotDestroyer(RealSocketManager, RealPortalCgroupController, registries, logger, onRetiredLifecycle = {})
        val ownership =
            WorkerOwnership(
                policy = PortalBrokerPolicy(),
                registries = registries,
                destroyer = destroyer,
                spawnWorkerFn = { error("unused") },
                getLifecycle = lifecycle::get,
                setLifecycle = {},
                onStartedLifecycle = {},
                logger = logger,
            )
        val shutdownCoordinator =
            PortalRecycleCoordinator(
                limits = limits,
                registries = registries,
                ownership = ownership,
                rejectFailedAdmission = {},
                spawnWorkerFn = {
                    spawnEntered.countDown()
                    allowFail.await(5, TimeUnit.SECONDS)
                    throw IllegalStateException("portal worker acquisition cancelled")
                },
                getLifecycle = lifecycle::get,
                logger = logger,
            )
        try {
            shutdownCoordinator.refillStandby()
            assertTrue(spawnEntered.await(5, TimeUnit.SECONDS))
            lifecycle.set(ProcessBrokerLifecycle.Closing)
            allowFail.countDown()
            ownership.maintenance.shutdown()
            assertTrue(ownership.maintenance.awaitTermination(5, TimeUnit.SECONDS))
            assertTrue(records.none { it.level.intValue() >= Level.WARNING.intValue() }, "unexpected warning during close: $records")
            assertTrue(records.any { it.level == Level.FINE && it.message.contains("standby") }, records.toString())
        } finally {
            allowFail.countDown()
            ownership.maintenance.shutdownNow()
        }

        // While Running, a real non-interrupted spawn failure must still log at WARNING.
        records.clear()
        val warningLogged = CountDownLatch(1)
        logger.addHandler(
            object : Handler() {
                override fun publish(record: LogRecord) {
                    if (record.level == Level.WARNING) warningLogged.countDown()
                }

                override fun flush() = Unit

                override fun close() = Unit
            },
        )
        val runningOwnership =
            WorkerOwnership(
                policy = PortalBrokerPolicy(),
                registries = registries,
                destroyer = destroyer,
                spawnWorkerFn = { error("unused") },
                getLifecycle = { ProcessBrokerLifecycle.Running },
                setLifecycle = {},
                onStartedLifecycle = {},
                logger = logger,
            )
        val runningCoordinator =
            PortalRecycleCoordinator(
                limits = limits,
                registries = registries,
                ownership = runningOwnership,
                rejectFailedAdmission = {},
                spawnWorkerFn = { throw IllegalStateException("transient spawn failure") },
                getLifecycle = { ProcessBrokerLifecycle.Running },
                logger = logger,
            )
        try {
            runningCoordinator.refillStandby()
            assertTrue(warningLogged.await(5, TimeUnit.SECONDS), "expected standby refill warning within 5s: $records")
            assertTrue(
                records.any { it.level == Level.WARNING && it.message.contains("failed to pre-warm standby") },
                records.toString(),
            )
        } finally {
            runningOwnership.maintenance.shutdownNow()
        }
    }
}
