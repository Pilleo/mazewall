package io.mazewall.enforcer.internal.supervisor

import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import java.util.concurrent.ConcurrentHashMap

/** Installation-scoped JVM state used while a supervisor listener resolves tracee threads. */
internal class SupervisorRuntimeContext(
    private val processIdentityResolver: ProcessIdentityResolver = ProcProcessIdentityResolver(),
) : Retireable {
    private data class Registration(
        val thread: Thread,
        val leases: Int,
    )

    private val threads = ConcurrentHashMap<Tid, Registration>()
    private val spawnAuthorizations = SpawnAuthorizationStore()
    private var closed = false

    @Synchronized
    fun register(
        tid: Tid,
        thread: Thread = Thread.currentThread(),
    ) {
        check(!closed) { "Supervisor runtime context is closed" }
        val previous = threads[tid]
        check(previous == null || previous.thread === thread) { "TID is already owned by another thread" }
        threads[tid] = Registration(thread, (previous?.leases ?: 0) + 1)
    }

    fun unregister(tid: Tid) {
        val shouldClear =
            synchronized(this) {
                val previous = threads[tid] ?: return
                if (previous.leases == 1) {
                    threads.remove(tid)
                    threads.isEmpty()
                } else {
                    threads[tid] = previous.copy(leases = previous.leases - 1)
                    false
                }
            }
        if (shouldClear) spawnAuthorizations.clear()
    }

    fun resolve(tid: Tid): Thread? = threads[tid]?.thread

    fun registerSpawn(
        pid: Pid,
        stack: List<StackTraceElement>,
        nowNanos: Long = System.nanoTime(),
    ): SpawnRegistrationResult {
        if (synchronized(this) { closed }) return SpawnRegistrationResult.CLOSED
        val identity = processIdentityResolver.resolve(pid)
            ?: return SpawnRegistrationResult.IDENTITY_UNAVAILABLE
        return spawnAuthorizations.register(identity, stack, nowNanos)
    }

    fun consumeSpawn(
        pid: Pid,
        nowNanos: Long = System.nanoTime(),
    ): SpawnAuthorizationResult {
        if (synchronized(this) { closed }) return SpawnAuthorizationResult.Rejected(SpawnRejection.CLOSED)
        val identity = processIdentityResolver.resolve(pid)
            ?: return SpawnAuthorizationResult.Rejected(SpawnRejection.IDENTITY_UNAVAILABLE)
        return spawnAuthorizations.consume(identity, nowNanos)
    }

    override fun retire() {
        synchronized(this) {
            closed = true
            threads.clear()
        }
        spawnAuthorizations.retire()
    }
}
