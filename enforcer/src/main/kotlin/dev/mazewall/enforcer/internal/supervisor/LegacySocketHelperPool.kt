package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.retireAfter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Legacy multi-slot helper pool lifecycle operations. */
internal class LegacySocketHelperPool(
    private val gate: Any,
    private val executor: ThreadPoolExecutor,
    private val reaper: ThreadPoolExecutor,
    private val helpers: ConcurrentHashMap<Thread, SocketHelper>,
    private val sessions: MutableSet<SocketHelperPool.Session>,
    private val cleanupFailure: AtomicReference<Throwable?>,
    private val prewarmTimeoutMillis: Long,
    private val phaseReader: () -> PoolPhase,
    private val phaseWriter: (PoolPhase) -> Unit,
    private val sessionFactory: () -> SocketHelperPool.Session,
) {
    internal var reap: (() -> Unit) -> CountDownLatch = { error("reap callback not bound") }

    fun session(): SocketHelperPool.Session =
        synchronized(gate) {
            check(!phaseReader().isClosed) { "Socket helper pool is closed" }
            sessionFactory().also { sessions += it }
        }

    fun prewarm() {
        val owner = synchronized(gate) {
            check(phaseReader() === PoolPhase.Initial) { "Socket helper startup already spent or closed" }
            check(executor.taskCount == 0L) { "Helper prewarm must precede operation admission" }
            sessionFactory().also { sessions += it }
        }
        owner.retireAfter {
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(prewarmTimeoutMillis)
            val jobs = List(executor.corePoolSize) { owner.prewarmSlot() }
            val prewarmMessage = "Socket helper prewarm timed out (${prewarmTimeoutMillis}ms for ${jobs.size} helpers)"
            jobs.forEach { job ->
                awaitCleanupDeadline(deadline - System.nanoTime(), prewarmMessage) { job.finished.await(it, TimeUnit.NANOSECONDS) }
                check(job.result.join() == SocketHelperResult.Connected) { "Authority helper startup failed" }
            }
        }
        synchronized(gate) {
            if (phaseReader() === PoolPhase.Initial) phaseWriter(PoolPhase.Prewarmed)
        }
    }

    fun close(deadline: Long) {
        val owners = synchronized(gate) { sessions.toList() }
        executor.shutdown()
        val cleanup = ResourceRetirement()
        owners.forEach { owner -> cleanup.attempt { owner.cancel() } }
        cleanup.attempt { awaitCleanupDeadline(deadline - System.nanoTime()) { executor.awaitTermination(it, TimeUnit.NANOSECONDS) } }
        val retirements = mutableListOf<CountDownLatch>()
        helpers.entries.forEach { (thread, helper) ->
            cleanup.attempt {
                retirements += reap {
                    helper.retire()
                    helpers.remove(thread, helper)
                }
            }
        }
        retirements.forEach { retired ->
            cleanup.attempt { awaitCleanupDeadline(deadline - System.nanoTime()) { retired.await(it, TimeUnit.NANOSECONDS) } }
        }
        if (helpers.isEmpty() && executor.isTerminated) reaper.shutdown()
        if (reaper.isShutdown) cleanup.attempt { awaitCleanupDeadline(deadline - System.nanoTime()) { reaper.awaitTermination(it, TimeUnit.NANOSECONDS) } }
        cleanupFailure.getAndSet(null)?.let { failure -> cleanup.attempt { throw failure } }
        cleanup.finish()
    }
}

/** Single-shot prestarted confined helper lease lifecycle operations. */
internal class ConfinedHelperLease(
    private val gate: Any,
    private val executor: ThreadPoolExecutor,
    private val reaper: ThreadPoolExecutor,
    private val helpers: ConcurrentHashMap<Thread, SocketHelper>,
    private val sessions: MutableSet<SocketHelperPool.Session>,
    private val phaseReader: () -> PoolPhase,
    private val phaseWriter: (PoolPhase) -> Unit,
    private val sessionFactory: (SocketHelperPool.Work.Confined) -> SocketHelperPool.Session,
) {
    fun processIdentity(): ProcessIdentity =
        synchronized(gate) {
            check(phaseReader() === PoolPhase.Prewarmed) { "Confined identity requires its unused prestarted slot" }
            requireNotNull(helpers.values.single().confinedIdentity) { "Prestarted helper has no acquired process identity" }
        }

    fun reserve(
        manifest: ConfinedManifest,
        deadline: ConfinedDeadline,
        plan: PreparedHelperReadPlan?,
    ): SocketHelperPool.Session =
        synchronized(gate) {
            check(phaseReader() === PoolPhase.Prewarmed) { "Confined helper needs its unused prestarted slot" }
            val slot = helpers.values.single()
            val exchange = ConfinedHelperJob(manifest, if (plan == null) ConfinedDelivery.Relay else ConfinedDelivery.Direct, deadline)
            val work = SocketHelperPool.Work.Confined(exchange, slot, plan)
            val session = sessionFactory(work)
            session.reserve(work)
            phaseWriter(PoolPhase.ConfinedSpent)
            sessions += session
            session
        }

    fun close(deadline: Long) {
        val owners = synchronized(gate) { sessions.toList() }
        executor.shutdown()
        val cleanup = ResourceRetirement()
        owners.forEach { cleanup.attempt(it::retire) }
        cleanup.attempt { awaitCleanupDeadline(deadline - System.nanoTime()) { executor.awaitTermination(it, TimeUnit.NANOSECONDS) } }
        val wasSpent = synchronized(gate) { phaseReader().isSpent }
        if (!wasSpent) {
            helpers.entries.forEach { (thread, helper) ->
                cleanup.attempt {
                    helper.retire()
                    helpers.remove(thread, helper)
                }
            }
        }
        if (synchronized(gate) { sessions.isEmpty() } && helpers.isEmpty() && executor.isTerminated) reaper.shutdown()
        if (reaper.isShutdown) cleanup.attempt { awaitCleanupDeadline(deadline - System.nanoTime()) { reaper.awaitTermination(it, TimeUnit.NANOSECONDS) } }
        cleanup.finish()
    }
}
