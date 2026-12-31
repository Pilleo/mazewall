@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal

import dev.mazewall.portal.wire.PortalHandleStubFactory
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.statefulhandles.ArchiveEntryNotFoundException
import test.statefulhandles.ArchiveSession
import test.statefulhandles.DevHandleService
import test.statefulhandles.ZipArchiveService
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine

@Execution(ExecutionMode.SAME_THREAD)
class PortalsStatefulHandleIntegrationTest {
    @Test
    fun `ZipArchiveService handle supports ReadFd, outbound PortalBlob, suspend fun, PortalGrantFrom, declared exceptions, and close`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val (contractJar, implJar) = buildJars(tempDir)
        val archivesDir = Files.createDirectory(tempDir.resolve("archives"))
        val companionDir = Files.createDirectory(tempDir.resolve("companion"))
        val zipFile =
            StatefulHandleTestFixtures.writeSampleZip(
                archivesDir.resolve("bundle.zip"),
                mapOf("hello.txt" to "hello-mazewall", "data.bin" to "0123456789"),
            )
        val companionFile = Files.writeString(companionDir.resolve("meta.txt"), "companion-secret-ok")
        val grantRoots =
            PortalGrantRoots.of(
                PortalGrantRoot(PortalGrantRootId("archives"), archivesDir),
                PortalGrantRoot(PortalGrantRootId("companion"), companionDir),
            )

        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar),
                    grantRoots = grantRoots,
                    limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = Duration.ofSeconds(10)),
                ),
            ).use { portal ->
                portal.openReadOnly(zipFile).use { zipFd ->
                    portal.service.open(zipFd).use { session ->
                        assertTrue(PortalHandles.isLive(session))
                        assertTrue(PortalHandles.workerEpoch(session) > 0)
                        assertEquals(listOf("hello.txt", "data.bin"), session.listEntries())
                        session.extractEntry("hello.txt").use { blob ->
                            assertEquals("hello-mazewall", blob.asInputStream().use { it.readAllBytes().decodeToString() })
                        }
                        assertEquals(2, runSuspendBlocking { session.countEntries() })
                        assertEquals(10, session.requireEntrySize("data.bin"))
                        val missing = assertThrows(ArchiveEntryNotFoundException::class.java) { session.requireEntrySize("nope.txt") }
                        assertTrue(missing.message.orEmpty().contains("nope.txt"))

                        // H-5: @PortalGrantFrom("companion") enforced on handle methods
                        portal.openReadOnly(companionFile).use { companionFd ->
                            assertEquals("companion-secret-ok", session.readCompanion(companionFd))
                        }
                        val wrongRoot = assertThrows(PortalCallException::class.java) { session.readCompanion(zipFd) }
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, wrongRoot.evidence)
                    }

                    // suspend fun returning @PortalHandle
                    runSuspendBlocking { portal.service.openSuspend(zipFd) }.use { suspendedSession ->
                        assertEquals(listOf("hello.txt", "data.bin"), suspendedSession.listEntries())
                    }
                }
            }
    }

    @Test
    fun `multi-worker epoch pinning isolates death to affected epoch and PortalIdempotentTransaction recovers cleanly`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val (contractJar, implJar) = buildJars(tempDir)
        val archivesDir = Files.createDirectory(tempDir.resolve("archives"))
        val zipFile = StatefulHandleTestFixtures.writeSampleZip(archivesDir.resolve("multi.zip"), mapOf("a.txt" to "alpha"))
        val deaths = CopyOnWriteArrayList<PortalDeathEvent>()

        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar),
                    grantRoots = PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("archives"), archivesDir)),
                    limits = PortalRuntimeLimits(workers = 3, maxAdmissions = 8, callTimeout = Duration.ofSeconds(10)),
                ),
            ).use { portal ->
                PortalHandles.onDeath(portal) { deaths += it }.use {
                    portal.openReadOnly(zipFile).use { zipFd ->
                        val handlesByEpoch = LinkedHashMap<Int, ArchiveSession>()
                        var tries = 0
                        while (handlesByEpoch.size < 3 && tries < 24) {
                            tries++
                            val h = portal.service.open(zipFd)
                            val ep = PortalHandles.workerEpoch(h)
                            if (ep in handlesByEpoch) {
                                h.close()
                            } else {
                                handlesByEpoch[ep] = h
                            }
                        }
                        assertEquals(3, handlesByEpoch.size, "expected handles pinned to all 3 distinct workers")
                        val sessions = handlesByEpoch.values.toList()
                        val victim = sessions[0]
                        val victimEpoch = PortalHandles.workerEpoch(victim)
                        val survivor1 = sessions[1]
                        val survivor2 = sessions[2]

                        assertThrows(PortalCallException::class.java) { victim.haltWorker() }
                        awaitCondition(Duration.ofSeconds(10), "death event for victim epoch $victimEpoch") {
                            deaths.any { it.workerEpoch == victimEpoch }
                        }
                        assertFalse(PortalHandles.isLive(victim))
                        val lost = assertThrows(PortalStateLostException::class.java) { victim.listEntries() }
                        assertEquals(victimEpoch, lost.workerEpoch)
                        victim.close() // idempotent no-op

                        // Survivors on the other 2 workers remain completely live!
                        assertTrue(PortalHandles.isLive(survivor1))
                        assertTrue(PortalHandles.isLive(survivor2))
                        assertEquals(listOf("a.txt"), survivor1.listEntries())
                        assertEquals(listOf("a.txt"), survivor2.listEntries())
                        survivor1.close()
                        survivor2.close()

                        // PortalIdempotentTransaction recovers after injected mid-transaction worker death under single totalDeadline
                        val crashedOnce = AtomicBoolean(false)
                        val attempts = AtomicInteger(0)
                        val tx =
                            PortalIdempotentTransaction
                                .builder()
                                .maxRetries(2)
                                .totalDeadline(Duration.ofSeconds(10))
                                .retryOnUnknownCompletion(true)
                                .initialBackoff(Duration.ofMillis(20))
                                .maxBackoff(Duration.ofMillis(100))
                                .build()
                        val recoveredEntries =
                            tx.execute(
                                init = {
                                    attempts.incrementAndGet()
                                    portal.service.open(zipFd)
                                },
                                action = { session ->
                                    if (crashedOnce.compareAndSet(false, true)) {
                                        session.haltWorker()
                                    }
                                    session.listEntries()
                                },
                            )
                        assertEquals(listOf("a.txt"), recoveredEntries)
                        assertEquals(2, attempts.get())
                    }
                }
            }
    }

    @Test
    fun `multiplexed worker serves concurrent handle calls and handles close racing an in-flight call safely`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val (contractJar, implJar) = buildJars(tempDir)
        val archivesDir = Files.createDirectory(tempDir.resolve("archives"))
        val zipFile =
            StatefulHandleTestFixtures.writeSampleZip(
                archivesDir.resolve("mux.zip"),
                mapOf("slow.txt" to "slow-ok", "fast.txt" to "fast-ok"),
            )

        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar),
                    grantRoots = PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("archives"), archivesDir)),
                    workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 4),
                    limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 8, callTimeout = Duration.ofSeconds(10)),
                ),
            ).use { portal ->
                val pool = Executors.newFixedThreadPool(4)
                try {
                    portal.openReadOnly(zipFile).use { zipFd ->
                        val s1 = portal.service.open(zipFd)
                        val s2 = portal.service.open(zipFd)
                        val started = CountDownLatch(1)
                        val inFlight =
                            pool.submit<String> {
                                started.countDown()
                                s1.slowRead(250L, "slow.txt")
                            }
                        val concurrentFast = pool.submit<String> { s2.slowRead(10L, "fast.txt") }
                        assertTrue(started.await(5, TimeUnit.SECONDS))
                        pauseMillis(50L)
                        // Close s1 while slowRead is still in flight on s1
                        s1.close()
                        assertEquals("slow-ok", inFlight.get(10, TimeUnit.SECONDS))
                        assertEquals("fast-ok", concurrentFast.get(10, TimeUnit.SECONDS))
                        assertFalse(PortalHandles.isLive(s1))
                        assertThrows(PortalCallException::class.java) { s1.listEntries() }
                        assertTrue(PortalHandles.isLive(s2))
                        s2.close()
                    }
                } finally {
                    pool.shutdownNow()
                }
            }
    }

    @Test
    fun `enforces TenantLease non-eviction, MaxCalls deferred recycle, OneShot refusal, and ElasticScaler non-scale-in`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val (contractJar, implJar) = buildJars(tempDir)
        val archivesDir = Files.createDirectory(tempDir.resolve("archives"))
        val zipFile = StatefulHandleTestFixtures.writeSampleZip(archivesDir.resolve("life.zip"), mapOf("k.txt" to "v"))
        val grantRoots = PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("archives"), archivesDir))
        val cp = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar)

        // 1. OneShot fails closed at startup on handle contracts
        assertThrows(IllegalArgumentException::class.java) {
            Portals
                .isolate(
                    ZipArchiveService::class.java,
                    StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        grantRoots = grantRoots,
                        limits =
                            PortalRuntimeLimits
                                .builder()
                                .workers(1)
                                .recyclePolicy(PortalRecyclePolicy.OneShot)
                                .build(),
                    ),
                ).close()
        }

        // 2. TenantLease: cross-tenant blocked, pinned slots never idle-recycled or evicted
        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = cp,
                    grantRoots = grantRoots,
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(2)
                            .maxAdmissions(8)
                            .callTimeout(Duration.ofSeconds(10))
                            .recyclePolicy(PortalRecyclePolicy.TenantLease(idleTimeout = Duration.ofMillis(150)))
                            .build(),
                ),
            ).use { portal ->
                portal.openReadOnly(zipFile).use { zipFd ->
                    val hA = PortalTenantContext.withTenant("tenant-a") { portal.service.open(zipFd) }
                    val hB = PortalTenantContext.withTenant("tenant-b") { portal.service.open(zipFd) }
                    // Cross-tenant call fails immediately with NOT_STARTED
                    val cross =
                        assertThrows(PortalCallException::class.java) {
                            PortalTenantContext.withTenant("tenant-b") { hA.listEntries() }
                        }
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, cross.evidence)
                    // Wait past idleTimeout — both pinned workers remain live
                    pauseMillis(250L)
                    assertEquals(listOf("k.txt"), PortalTenantContext.withTenant("tenant-a") { hA.listEntries() })
                    assertEquals(listOf("k.txt"), PortalTenantContext.withTenant("tenant-b") { hB.listEntries() })
                    // Tenant C cannot evict pinned workers -> PortalTimeoutException(NOT_STARTED)
                    val evictedDenied =
                        assertThrows(PortalTimeoutException::class.java) {
                            PortalIdempotentTransaction
                                .builder()
                                .maxRetries(0)
                                .totalDeadline(Duration.ofMillis(400))
                                .build()
                                .execute {
                                    PortalTenantContext.withTenant("tenant-c") { portal.service.pingPid() }
                                }
                        }
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, evictedDenied.evidence)
                    // Unpin tenant A -> tenant C now succeeds
                    hA.close()
                    assertTrue(PortalTenantContext.withTenant("tenant-c") { portal.service.pingPid() } > 0L)
                    hB.close()
                }
            }

        // 3. MaxCalls(2): recycle deferred until last handle closes, then fires immediately
        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = cp,
                    grantRoots = grantRoots,
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(1)
                            .maxAdmissions(4)
                            .callTimeout(Duration.ofSeconds(10))
                            .recyclePolicy(PortalRecyclePolicy.MaxCalls(2))
                            .build(),
                ),
            ).use { portal ->
                portal.openReadOnly(zipFile).use { zipFd ->
                    val s = portal.service.open(zipFd)
                    val pid1 = s.workerPid()
                    assertEquals(pid1, s.workerPid()) // 3rd call, still pinned -> not recycled yet
                    s.close() // unpinned -> deferred MaxCalls recycle fires
                    awaitCondition(Duration.ofSeconds(10), "worker replaced after deferred MaxCalls recycle") {
                        val pids = portal.health().workerPids
                        pids.size == 1 && pids.single() != pid1
                    }
                    assertNotEquals(pid1, portal.service.pingPid())
                }
            }

        // 4. PortalElasticScaler (minWorkers = 0): never scales in while handle is pinned; scales down after close
        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = cp,
                    grantRoots = grantRoots,
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(2)
                            .minWorkers(0)
                            .idleKeepAlive(Duration.ofMillis(150))
                            .maxAdmissions(4)
                            .callTimeout(Duration.ofSeconds(10))
                            .build(),
                ),
            ).use { portal ->
                portal.openReadOnly(zipFile).use { zipFd ->
                    val s = portal.service.open(zipFd)
                    val pid = s.workerPid()
                    pauseMillis(350L)
                    assertEquals(listOf(pid), portal.health().workerPids)
                    assertEquals(listOf("k.txt"), s.listEntries())
                    s.close()
                    awaitCondition(Duration.ofSeconds(10), "elastic worker scales to zero after handle close") {
                        portal.health().workerPids.isEmpty()
                    }
                }
            }
    }

    @Test
    fun `enforces maxHandlesPerWorker, Cleaner GC leak reclamation, H-1 callback close on 1 worker, and hostile slotId PROTOCOL_VIOLATION`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val (contractJar, implJar) = buildJars(tempDir)
        val archivesDir = Files.createDirectory(tempDir.resolve("archives"))
        val zipFile = StatefulHandleTestFixtures.writeSampleZip(archivesDir.resolve("sec.zip"), mapOf("f.txt" to "ok"))
        val grantRoots = PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("archives"), archivesDir))
        val cp = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar)

        // 1. Honest maxHandlesPerWorker = 2 + H-1 callback-thread close on workers = 1
        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = cp,
                    grantRoots = grantRoots,
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(1)
                            .maxAdmissions(4)
                            .callTimeout(Duration.ofSeconds(10))
                            .maxHandlesPerWorker(2)
                            .build(),
                ),
            ).use { portal ->
                portal.openReadOnly(zipFile).use { zipFd ->
                    val pidBefore = portal.warmUp().workerPids.single()
                    val h1 = portal.service.open(zipFd)
                    val h2 = portal.service.open(zipFd)
                    // 3rd handle rejected cleanly by WorkerHandleTable without killing the worker
                    assertThrows(PortalRemoteCallException::class.java) { portal.service.open(zipFd) }
                    assertEquals(pidBefore, portal.health().workerPids.single())

                    // H-1: close h1 AND h2 inside a host callback on workers == 1 -> zero deadlock!
                    val startNs = System.nanoTime()
                    val cbResult =
                        portal.service.runCallback("close-both") {
                            h1.close()
                            h2.close()
                            "released"
                        }
                    val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs)
                    assertEquals("cb:released", cbResult)
                    assertTrue(elapsedMs < 3_000L, "H-1 callback close took ${elapsedMs}ms")

                    // Coalesced deferred drainer frees worker slots so new opens succeed without restart
                    awaitCondition(Duration.ofSeconds(5), "deferred drainer releases handles freed inside callback") {
                        try {
                            portal.service.open(zipFd).close()
                            true
                        } catch (_: PortalRemoteCallException) {
                            false
                        }
                    }
                    assertEquals(pidBefore, portal.health().workerPids.single())
                }
            }

        // 2. Cleaner GC leak reclamation (maxHandlesPerWorker = 1)
        val leakLogs = CopyOnWriteArrayList<String>()
        val brokerLogger = Logger.getLogger(ProcessBroker::class.java.name)
        val logHandler =
            object : Handler() {
                override fun publish(record: LogRecord) {
                    if (record.level.intValue() >= Level.WARNING.intValue() && record.message.orEmpty().contains("Leaked @PortalHandle")) {
                        leakLogs += record.message
                    }
                }

                override fun flush() {}

                override fun close() {}
            }
        brokerLogger.addHandler(logHandler)
        try {
            Portals
                .isolate(
                    ZipArchiveService::class.java,
                    StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        grantRoots = grantRoots,
                        limits =
                            PortalRuntimeLimits
                                .builder()
                                .workers(1)
                                .maxAdmissions(4)
                                .callTimeout(Duration.ofSeconds(10))
                                .maxHandlesPerWorker(1)
                                .build(),
                    ),
                ).use { portal ->
                    portal.openReadOnly(zipFile).use { zipFd ->
                        leakOneHandle(portal.service, zipFd)
                        awaitCondition(Duration.ofSeconds(10), "GC Cleaner reclaims leaked handle and emits WARNING") {
                            System.gc()
                            if (leakLogs.isEmpty()) return@awaitCondition false
                            try {
                                portal.service.open(zipFd).close()
                                true
                            } catch (_: PortalRemoteCallException) {
                                false
                            }
                        }
                        assertTrue(leakLogs.isNotEmpty())
                    }
                }
        } finally {
            brokerLogger.removeHandler(logHandler)
        }

        // 3. Hostile worker returning slotId == 0 or duplicate slotId -> immediate PROTOCOL_VIOLATION + worker kill
        val hostile = StatefulHandleTestFixtures.buildHostileSlotFixture(tempDir)
        val method = PortalMethod.Generated(StatefulHandleTestFixtures.HOSTILE_SLOT_METHOD_ID)
        val dummyFactory = PortalHandleStubFactory<AutoCloseable> { _, pin -> AutoCloseable { pin.close() } }
        ProcessBroker(
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = Duration.ofSeconds(10)),
            workerClasspath = hostile.brokerClasspath,
            workerLaunch = hostile.workerLaunch,
        ).use { broker ->
            val deaths = CopyOnWriteArrayList<PortalDeathEvent>()
            broker.registerDeathListener { deaths += it }.use {
                broker.start()
                val pid1 = broker.workerPids.single()
                assertThrows(PortalMalformedPayloadException::class.java) {
                    broker.invokeHandleOpen(
                        method = method,
                        handleTypeId = 1,
                        handleContractName = "HostileHandle",
                        encode = { it.string("zero") },
                        factory = dummyFactory,
                    )
                }
                awaitCondition(Duration.ofSeconds(10), "hostile zero-slot worker quarantined with PROTOCOL_VIOLATION") {
                    deaths.any { it.reason == SlotRetirementReason.PROTOCOL_VIOLATION } &&
                        broker.idleSize() == 1 &&
                        broker.workerPids.singleOrNull() != pid1
                }
                val pid2 = broker.workerPids.single()
                deaths.clear()

                // First dup open returns slotId=1 (valid), second returns duplicate slotId=1 -> PROTOCOL_VIOLATION
                val first =
                    broker.invokeHandleOpen(
                        method = method,
                        handleTypeId = 1,
                        handleContractName = "HostileHandle",
                        encode = { it.string("dup") },
                        factory = dummyFactory,
                    )
                assertThrows(PortalMalformedPayloadException::class.java) {
                    broker.invokeHandleOpen(
                        method = method,
                        handleTypeId = 1,
                        handleContractName = "HostileHandle",
                        encode = { it.string("dup") },
                        factory = dummyFactory,
                    )
                }
                awaitCondition(Duration.ofSeconds(10), "hostile duplicate-slot worker quarantined with PROTOCOL_VIOLATION") {
                    deaths.any { it.reason == SlotRetirementReason.PROTOCOL_VIOLATION } &&
                        broker.idleSize() == 1 &&
                        broker.workerPids.singleOrNull() != pid2
                }
                first.close()
            }
        }
    }

    @Test
    fun `handle close after expired PortalCallDeadline still releases worker slot without leaking pin`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val (contractJar, implJar) = buildJars(tempDir)
        val archivesDir = Files.createDirectory(tempDir.resolve("archives"))
        val zipFile = StatefulHandleTestFixtures.writeSampleZip(archivesDir.resolve("expired.zip"), mapOf("f.txt" to "ok"))
        val grantRoots = PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("archives"), archivesDir))
        val cp = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar)

        // 1. Reuse + maxHandlesPerWorker = 1: handle.close() inside finally of an expired PortalIdempotentTransaction
        //    must release the single handle slot on the SAME live worker without leaking RELEASING state.
        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = cp,
                    grantRoots = grantRoots,
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(1)
                            .maxAdmissions(4)
                            .callTimeout(Duration.ofSeconds(10))
                            .maxHandlesPerWorker(1)
                            .build(),
                ),
            ).use { portal ->
                portal.openReadOnly(zipFile).use { zipFd ->
                    val pidBefore = portal.warmUp().workerPids.single()
                    val tx =
                        PortalIdempotentTransaction
                            .builder()
                            .maxRetries(0)
                            .totalDeadline(Duration.ofMillis(120))
                            .build()
                    val timedOut =
                        assertThrows(PortalTimeoutException::class.java) {
                            tx.execute(
                                init = { portal.service.open(zipFd) },
                                action = { session ->
                                    assertEquals(pidBefore, session.workerPid())
                                    pauseMillis(180L)
                                    session.listEntries()
                                },
                            )
                        }
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, timedOut.evidence)
                    assertEquals(pidBefore, portal.health().workerPids.single())
                    portal.service.open(zipFd).use { next ->
                        assertEquals(pidBefore, next.workerPid())
                        assertEquals(listOf("f.txt"), next.listEntries())
                    }
                }
            }

        // 2. MaxCalls(2) + maxHandlesPerWorker = 1: deferred recycle must still trigger after expired-deadline close
        Portals
            .isolate(
                ZipArchiveService::class.java,
                StatefulHandleTestFixtures.ZIP_ARCHIVE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = cp,
                    grantRoots = grantRoots,
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(1)
                            .maxAdmissions(4)
                            .callTimeout(Duration.ofSeconds(10))
                            .maxHandlesPerWorker(1)
                            .recyclePolicy(PortalRecyclePolicy.MaxCalls(2))
                            .build(),
                ),
            ).use { portal ->
                portal.openReadOnly(zipFile).use { zipFd ->
                    val pidBefore = portal.warmUp().workerPids.single()
                    val tx =
                        PortalIdempotentTransaction
                            .builder()
                            .maxRetries(0)
                            .totalDeadline(Duration.ofMillis(120))
                            .build()
                    assertThrows(PortalTimeoutException::class.java) {
                        tx.execute(
                            init = { portal.service.open(zipFd) },
                            action = { session ->
                                assertEquals(pidBefore, session.workerPid())
                                pauseMillis(180L)
                                session.listEntries()
                            },
                        )
                    }
                    awaitCondition(Duration.ofSeconds(10), "MaxCalls deferred recycle fires after expired-deadline close") {
                        val pids = portal.health().workerPids
                        pids.size == 1 && pids.single() != pidBefore
                    }
                }
            }
    }

    @Test
    fun `CrossPlatformDevOnly supports stateful handles, PortalIdempotentTransaction, and TenantLease parity`(
        @TempDir tempDir: Path,
    ) {
        val (contractJar, implJar) = buildJars(tempDir)
        val cp = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar)

        Portals
            .isolate(
                DevHandleService::class.java,
                StatefulHandleTestFixtures.DEV_HANDLE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = cp,
                    containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(2)
                            .maxAdmissions(4)
                            .callTimeout(Duration.ofSeconds(10))
                            .recyclePolicy(PortalRecyclePolicy.TenantLease(idleTimeout = Duration.ofMillis(200)))
                            .build(),
                ),
            ).use { portal ->
                PortalTenantContext.withTenant("dev-t1") {
                    portal.service.open("alpha").use { session ->
                        assertTrue(PortalHandles.isLive(session))
                        assertEquals("alpha", session.label())
                        session.extractBlob("item").use { blob ->
                            assertEquals("alpha:item", blob.asInputStream().use { it.readAllBytes().decodeToString() })
                        }
                    }
                }

                // Transaction retry across simulated crash in CrossPlatformDevOnly
                val crashedOnce = AtomicBoolean(false)
                val tx =
                    PortalIdempotentTransaction
                        .builder()
                        .maxRetries(2)
                        .totalDeadline(Duration.ofSeconds(10))
                        .retryOnUnknownCompletion(true)
                        .build()
                val label =
                    PortalTenantContext.withTenant("dev-t2") {
                        tx.execute(
                            init = { portal.service.open("recovered") },
                            action = { session ->
                                if (crashedOnce.compareAndSet(false, true)) {
                                    session.haltWorker()
                                }
                                session.label()
                            },
                        )
                    }
                assertEquals("recovered", label)
            }
    }

    private fun leakOneHandle(
        service: ZipArchiveService,
        zipFd: Capability.ReadFd,
    ) {
        val leaked = service.open(zipFd)
        assertEquals(listOf("f.txt"), leaked.listEntries())
    }

    private fun buildJars(tempDir: Path): Pair<Path, Path> {
        val contractJar = StatefulHandleTestFixtures.packageContractsJar(tempDir)
        val implJar = StatefulHandleTestFixtures.compileImplementationsJar(tempDir, contractJar)
        return contractJar to implJar
    }

    private fun <T> runSuspendBlocking(block: suspend () -> T): T {
        val latch = CountDownLatch(1)
        val outcome = AtomicReference<Result<T>>()
        block.startCoroutine(
            object : Continuation<T> {
                override val context: CoroutineContext = EmptyCoroutineContext

                override fun resumeWith(result: Result<T>) {
                    outcome.set(result)
                    latch.countDown()
                }
            },
        )
        assertTrue(latch.await(10, TimeUnit.SECONDS), "suspend call timed out")
        return outcome.get().getOrThrow()
    }

    private fun pauseMillis(millis: Long) {
        CountDownLatch(1).await(millis, TimeUnit.MILLISECONDS)
    }

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")
}
