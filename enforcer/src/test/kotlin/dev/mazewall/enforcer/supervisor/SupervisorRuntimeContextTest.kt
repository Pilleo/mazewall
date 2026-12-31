package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import kotlin.test.Test
import kotlin.test.assertNull
import kotlin.test.assertSame

class SupervisorRuntimeContextTest {
    @Test
    fun `closing task session permits sequential registration on permanent runtime`() {
        val runtime = SupervisorRuntimeContext()
        val tid = Tid(44)
        runtime.register(tid)
        SupervisorSession(tid, runtime).retire()
        runtime.register(tid)
        assertSame(Thread.currentThread(), runtime.resolve(tid))
        runtime.retire()
    }

    @Test
    fun `closing nested task lease preserves outer registration`() {
        val runtime = SupervisorRuntimeContext()
        val tid = Tid(45)
        runtime.register(tid)
        val outer = SupervisorSession(tid, runtime)
        runtime.register(tid)
        val inner = SupervisorSession(tid, runtime)
        inner.retire()
        inner.retire()
        assertSame(Thread.currentThread(), runtime.resolve(tid))
        outer.retire()
        assertNull(runtime.resolve(tid))
        runtime.retire()
    }

    @Test
    fun `registrations are isolated and session close removes only its own thread`() {
        val first = SupervisorRuntimeContext()
        val second = SupervisorRuntimeContext()
        val firstThread = Thread.currentThread()
        val secondThread = Thread("second-session")
        val tid = Tid(42)

        first.register(tid, firstThread)
        second.register(tid, secondThread)
        SupervisorSession(tid, first).retire()

        assertNull(first.resolve(tid))
        assertSame(secondThread, second.resolve(tid))
    }
}
