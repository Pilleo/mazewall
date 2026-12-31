package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Tid
import java.util.concurrent.ConcurrentHashMap

/** Installation-scoped JVM state used while a supervisor listener resolves tracee threads. */
internal class SupervisorRuntimeContext : Retireable {
    private data class Registration(
        val thread: Thread,
        val leases: Int,
    )

    private val threads = ConcurrentHashMap<Tid, Registration>()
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
        synchronized(this) {
            val previous = threads[tid] ?: return
            if (previous.leases == 1) {
                threads.remove(tid)
            } else {
                threads[tid] = previous.copy(leases = previous.leases - 1)
            }
        }
    }

    fun resolve(tid: Tid): Thread? = threads[tid]?.thread

    override fun retire() {
        synchronized(this) {
            closed = true
            threads.clear()
        }
    }
}
