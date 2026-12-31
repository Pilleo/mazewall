package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.internal.execution.FrozenStackScoping
import dev.mazewall.enforcer.internal.execution.OwnedDomain
import dev.mazewall.enforcer.internal.execution.OwnedInvocation
import dev.mazewall.enforcer.internal.execution.RuntimeOperationsPermit
import dev.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import dev.mazewall.enforcer.internal.supervisor.SupervisorPrewarmBudget
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.landlock.PreparedLandlock
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import java.lang.management.ManagementFactory
import java.lang.reflect.InvocationTargetException
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class OwnedRuntimeTest : OwnedRuntimeTestBase() {
    private fun readPrivateRuntimeField(
        runtime: ManagedRuntime,
        name: String,
    ): Any? = ManagedRuntimeWhiteBox.readField(runtime, name)

    fun `a domain dropped from the runtime map still submits while the runtime is open`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val shared = readPrivateRuntimeField(runtime, "shared") as ManagedRuntime.RuntimeState
            val domains = shared.domains
            assertTrue(domains.remove(domain.generation) != null)
            assertEquals(ExecutionDiagnosticState.READY, domain.diagnostics().state)
            assertEquals(
                7,
                runtime
                    .submit(domain, Callable { 7 })
                    .result()
                    .toCompletableFuture()
                    .get(5, TimeUnit.SECONDS),
            )
            domains[domain.generation] = domain.resource
            assertEquals(DrainReport.Complete, runtime.drain(timeout))
            assertEquals(ExecutionDiagnosticState.CLOSED, domain.diagnostics().state)
            val closed = assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
            assertEquals("Runtime is not admitting", closed.message)
        }
    }

    @Test
    fun `custom scoping captures once on caller before readiness and freezes handler membership`() {
        open().use { runtime ->
            val caller = Thread.currentThread()
            val reads = AtomicInteger()
            val handlers = mutableMapOf<Syscall, ScopingHandler>()
            val scoping = object : StacktraceScopingPolicy {
                override val handlers: Map<Syscall, ScopingHandler>
                    get() {
                        assertTrue(Thread.currentThread() === caller)
                        reads.incrementAndGet()
                        return handlers
                    }
            }
            engine.process.onPrctl = { command ->
                if (command is PrctlCommand.SetNoNewPrivs) handlers[Syscall.GETPID] = { _, _, _ -> true }
                LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
            }
            val domain = runtime.prepare(policy(), DomainLimits(1, 1), scoping)
            val resource = domain.resource
            val frozen = resource.scoping as FrozenStackScoping.Legacy
            assertEquals(1, reads.get())
            assertTrue(handlers.isNotEmpty())
            val observed = AtomicReference<FrozenStackScoping>()
            val handle = runtime.submit(
                domain,
                Callable {
                    observed.set(RuntimeWorkerContext.scoping)
                    Thread.currentThread()
                },
            )
            val worker = handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
            assertSame(frozen, observed.get())
            assertTrue(worker !== caller)
            assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals(DrainReport.Complete, runtime.drain(timeout))
            assertFalse(worker.isAlive)
        }
    }

    @Test
    fun `public synthetic runtime constructor cannot admit a domain before baseline`() {
        val constructor = ManagedRuntime::class.java.getConstructor(
            Boolean::class.javaPrimitiveType,
            Duration::class.java,
            Duration::class.java,
            kotlin.jvm.internal.DefaultConstructorMarker::class.java,
        )
        val runtime = constructor.newInstance(true, timeout, timeout, null)
        try {
            assertFailsWith<RejectedExecutionException> { runtime.prepare(policy(), DomainLimits(1, 1)) }
            val managerThread = readPrivateRuntimeField(runtime, "managerThread") as AtomicReference<*>
            assertNull(managerThread.get())
        } finally {
            runtime.drain(timeout)
        }
    }

    @Test
    fun `static scoping boundary rejects another original runtime state`() {
        val constructor = ManagedRuntime::class.java.getConstructor(
            Boolean::class.javaPrimitiveType,
            Duration::class.java,
            Duration::class.java,
            kotlin.jvm.internal.DefaultConstructorMarker::class.java,
        )
        val first = constructor.newInstance(true, timeout, timeout, null)
        val second = constructor.newInstance(true, timeout, timeout, null)
        try {
            val shared = readPrivateRuntimeField(second, "shared") as ManagedRuntime.RuntimeState
            val boundary = Class
                .forName("dev.mazewall.enforcer.api.execution.ManagedRuntime\$ScopingFailureBoundary")
                .getDeclaredConstructor(ManagedRuntime::class.java, shared.javaClass, RuntimeOperationsPermit::class.java)
                .apply { isAccessible = true }
            val originalPermit = readPrivateRuntimeField(first, "operationsPermit") as RuntimeOperationsPermit
            val failure = assertFailsWith<InvocationTargetException> { boundary.newInstance(first, shared, originalPermit) }
            assertIs<IllegalStateException>(failure.cause)
            assertEquals(DrainReport.Complete, first.drain(timeout))
            assertEquals(DrainReport.Complete, second.drain(timeout))
        } finally {
            first.drain(timeout)
            second.drain(timeout)
        }
    }

    @Test
    fun `clearing a reflected domain map cannot complete a live worker`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        val domain = runtime.prepare(policy(), DomainLimits(1, 1))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        try {
            runtime.submit(
                domain,
                Callable {
                    entered.countDown()
                    while (release.count > 0) {
                        try {
                            release.await()
                        } catch (_: InterruptedException) {
                        }
                    }
                    42
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofMillis(200)))
        } finally {
            release.countDown()
        }
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        owner.close()
    }

    @Test
    fun `Java try with resources retains startup Error without self suppression`() {
        val source = Files.writeString(
            directDirectory.resolve("OwnerTry.java"),
            "public class OwnerTry { public static void run(AutoCloseable c, Runnable r) throws Exception { try (c) { r.run(); } } }",
        )
        assertEquals(
            0,
            javax.tools.ToolProvider
                .getSystemJavaCompiler()
                .run(null, null, null, "-d", directDirectory.toString(), source.toString()),
        )
        val failure = AssertionError("Java startup fatal")
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.SetNoNewPrivs) throw failure
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        URLClassLoader(arrayOf(directDirectory.toUri().toURL()), javaClass.classLoader).use { loader ->
            val method = loader.loadClass("OwnerTry").getMethod("run", AutoCloseable::class.java, Runnable::class.java)
            val thrown = assertFailsWith<InvocationTargetException> {
                method.invoke(null, owner, Runnable { owner.start(timeout, timeout) })
            }
            assertSame(failure, thrown.cause)
            assertFalse(failure.suppressed.any { it === failure })
            val suppressed = failure.suppressed.filterIsInstance<RuntimeAcquisitionUnknownException>().single()
            assertSame(failure, suppressed.cause)
            assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
            assertSame(failure, assertFailsWith<RuntimeAcquisitionUnknownException> { owner.close() }.cause)
            assertTrue(owner.isPhysicalCompleteForTest())
        }
    }

    @Test
    fun `runtime operations reject foreign permit through ordinary same package lookup`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        try {
            val accessor = ManagedRuntime::class.java.getMethod("access\$getOperations\$p", ManagedRuntime::class.java)
            val actual = accessor.invoke(null, runtime) as ManagedRuntime.RuntimeOperations
            assertFailsWith<IllegalStateException> { actual.requireAdmission(RuntimeOperationsPermit()) }
            val admissionMethod = actual.javaClass.getMethod("requireAdmission", RuntimeOperationsPermit::class.java)
            assertIs<NullPointerException>(assertFailsWith<InvocationTargetException> { admissionMethod.invoke(actual, null) }.cause)
            assertEquals(false, actual.managerTerminated(RuntimeOperationsPermit()))
            val nativeCalls = AtomicInteger()
            engine.process.onPrctl = { command ->
                nativeCalls.incrementAndGet()
                LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
            }
            assertFailsWith<IllegalStateException> { actual.installInitialBaseline(RuntimeOperationsPermit(), ProcessPolicyBuilder.denyList().blockProcessCreation().build()) }
            assertEquals(0, nativeCalls.get())
            assertIs<ManagedRuntimeAcquisitionStatus.Active>(owner.status())
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            assertEquals(
                42,
                runtime
                    .submit(domain, Callable { 42 })
                    .result()
                    .toCompletableFuture()
                    .get(5, TimeUnit.SECONDS),
            )
        } finally {
            owner.close()
        }
    }
}
