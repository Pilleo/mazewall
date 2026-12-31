package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*

class SupervisorInstallationLifetimeTest {
    @Test fun `failure closes a listener once even when owner later retires`() {
        val closes = AtomicInteger()
        val lifetime = SupervisorInstallationLifetime(Thread.currentThread(), SupervisorRuntimeContext())
        lifetime.attach(AutoCloseable { closes.incrementAndGet() })
        lifetime.fail(IllegalStateException("listener failed"))
        lifetime.fail(IllegalStateException("second failure"))
        lifetime.retire()
        assertEquals(1, closes.get())
        assertTrue(lifetime.retirementComplete())
    }

    @Test fun `listener attached after installation failure is immediately stopped`() {
        val closes = AtomicInteger()
        val lifetime = SupervisorInstallationLifetime(Thread.currentThread(), SupervisorRuntimeContext())
        val original = IllegalStateException("startup expired")
        lifetime.fail(original)
        try {
            lifetime.attach(AutoCloseable { closes.incrementAndGet() })
            assertEquals(1, closes.get())
            val refusal = assertFailsWith<IllegalStateException> { lifetime.requireReusable() }
            assertSame(original, refusal.cause)
        } finally {
            lifetime.retire()
        }
        assertEquals(1, closes.get())
    }

    @Test fun `reactor failure retires runtime and rejects another task lease`() {
        val release = CountDownLatch(1)
        val owner = Thread { release.await() }.apply { start() }
        val runtime = SupervisorRuntimeContext()
        val lifetime = SupervisorInstallationLifetime(owner, runtime)
        try {
            lifetime.fail(IllegalStateException("validation reactor exited"))

            assertFailsWith<IllegalStateException> { lifetime.requireReusable() }
            assertFailsWith<IllegalStateException> { runtime.register(Tid(51), owner) }
        } finally {
            release.countDown()
            lifetime.retire()
            owner.join(5_000)
        }
    }

    @Test fun `owner termination retires runtime and listener exactly once`() {
        val release = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        val closes = AtomicInteger()
        val owner = Thread { release.await() }.apply { start() }
        val runtime = SupervisorRuntimeContext()
        val lifetime = SupervisorInstallationLifetime(owner, runtime)
        lifetime.attach(
            AutoCloseable {
            closes.incrementAndGet()
            stopped.countDown()
        },
        )
        lifetime.start()
        try {
            runtime.register(Tid(50), owner)
            SupervisorSession(Tid(50), runtime).retire()
            assertEquals(0, closes.get())
            runtime.register(Tid(50), owner)
            release.countDown()
            owner.join(5000)
            assertTrue(stopped.await(5, TimeUnit.SECONDS))
            assertFailsWith<IllegalStateException> { runtime.register(Tid(50), owner) }
            lifetime.retire()
            assertEquals(1, closes.get())
        } finally {
            release.countDown()
            lifetime.retire()
            owner.join(5000)
        }
    }
}
