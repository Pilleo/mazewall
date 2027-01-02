@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ThreadLeakPolicy
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.NativeTaskSnapshot
import dev.mazewall.kernelhound.internal.testing.ThreadLeakSnapshot
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

@Tag("kernel")
class NativeThreadLeakIntegrationTest {
    private val isLinux = System.getProperty("os.name").orEmpty().contains("Linux", ignoreCase = true)

    private data class NativePthread(
        val handle: Long,
        val pthreadCancel: MethodHandle,
        val pthreadJoin: MethodHandle,
    ) : AutoCloseable {
        override fun close() {
            pthreadCancel.invoke(handle) as Int
            pthreadJoin.invoke(handle, MemorySegment.NULL) as Int
        }
    }

    private fun spawnUnattachedPthread(): NativePthread {
        val linker = Linker.nativeLinker()
        val lookup = linker.defaultLookup()
        val pthreadCreate =
            linker.downcallHandle(
                lookup.findOrThrow("pthread_create"),
                FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                ),
            )
        val pthreadCancel =
            linker.downcallHandle(
                lookup.findOrThrow("pthread_cancel"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG),
            )
        val pthreadJoin =
            linker.downcallHandle(
                lookup.findOrThrow("pthread_join"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS),
            )
        // `pause` is a POSIX cancellation point and runs without attaching the OS thread to HotSpot.
        val pauseFn = lookup.findOrThrow("pause")
        val handle =
            Arena.ofConfined().use { arena ->
                val outTid = arena.allocate(ValueLayout.JAVA_LONG)
                val rc = pthreadCreate.invoke(outTid, MemorySegment.NULL, pauseFn, MemorySegment.NULL) as Int
                check(rc == 0) { "pthread_create failed with rc=$rc" }
                outTid.get(ValueLayout.JAVA_LONG, 0L)
            }
        return NativePthread(handle, pthreadCancel, pthreadJoin)
    }

    @Test
    fun `clean scope passes with zero native thread leaks`() {
        assumeTrue(isLinux, "Linux /proc/self/task required")
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("clean-native-scope")
                .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                .threadLeakPolicy(ThreadLeakPolicy.forbidNative())
                .build()
        val before = assertNotNull(NativeTaskSnapshot.capture(spec.onUnsupportedPlatform))
        val after = assertNotNull(NativeTaskSnapshot.capture(spec.onUnsupportedPlatform))
        val leaked = NativeTaskSnapshot.findLeakedTasks(before, after)
        val evaluator = IoBoundaryEvaluator(spec)
        evaluator.finalizeScope(
            tcpBytesDelta = 0L,
            beforeDescriptors = emptySet(),
            afterDescriptors = emptySet(),
            leakedNativeTasks = leaked,
        )
        assertTrue(evaluator.violations().isEmpty(), "Expected no violations, got: ${evaluator.violations()}")
    }

    @Test
    fun `leaked unattached OS thread triggers NATIVE_THREAD_LEAK_DETECTED with processGlobal true`() {
        assumeTrue(isLinux, "Linux /proc/self/task required")
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("leaked-pthread-scope")
                .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                .threadLeakPolicy(ThreadLeakPolicy.forbidNative())
                .build()
        val before = assertNotNull(NativeTaskSnapshot.capture(spec.onUnsupportedPlatform))
        val leakedViolations =
            spawnUnattachedPthread().use {
                val after = assertNotNull(NativeTaskSnapshot.capture(spec.onUnsupportedPlatform))
                val leaked = NativeTaskSnapshot.findLeakedTasks(before, after)
                val evaluator = IoBoundaryEvaluator(spec)
                evaluator.finalizeScope(
                    tcpBytesDelta = 0L,
                    beforeDescriptors = emptySet(),
                    afterDescriptors = emptySet(),
                    leakedNativeTasks = leaked,
                )
                evaluator.violations()
            }

        val nativeLeaks = leakedViolations.filter { it.rule == ViolationRule.NATIVE_THREAD_LEAK_DETECTED }
        assertTrue(nativeLeaks.isNotEmpty(), "Expected NATIVE_THREAD_LEAK_DETECTED, got: $leakedViolations")
        val violation = nativeLeaks.first()
        assertTrue(violation.processGlobal)
        assertEquals(-1L, violation.logicalThreadId)
        assertFalse(violation.isVirtualThread)
        assertTrue(violation.afterScopeClose)
        assertTrue(violation.tid > 0)
    }

    @Test
    fun `leaked JVM platform thread does not emit duplicate native leak violation`() {
        assumeTrue(isLinux, "Linux /proc/self/task required")
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("platform-dedup-scope")
                .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                .threadLeakPolicy(ThreadLeakPolicy.forbidAll())
                .build()
        val started = CountDownLatch(1)
        val stop = CountDownLatch(1)
        val threadName = "kh-nat-dedup-worker-99"
        val beforeJvm = ThreadLeakSnapshot.captureThreadIds()
        val beforeNative = assertNotNull(NativeTaskSnapshot.capture(spec.onUnsupportedPlatform))
        val worker =
            Thread(
                {
                    started.countDown()
                    stop.await(10, TimeUnit.SECONDS)
                },
                threadName,
            ).apply {
                isDaemon = true
                start()
            }
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS), "Worker thread did not start in time")
            val afterNative = assertNotNull(NativeTaskSnapshot.capture(spec.onUnsupportedPlatform))
            val leakedJvm =
                ThreadLeakSnapshot.findLeakedThreads(
                    beforeIds = beforeJvm,
                    nonDaemonOnly = false,
                    excludeRegex = null,
                )
            val leakedNative = NativeTaskSnapshot.findLeakedTasks(beforeNative, afterNative)
            val evaluator = IoBoundaryEvaluator(spec)
            evaluator.finalizeScope(
                tcpBytesDelta = 0L,
                beforeDescriptors = emptySet(),
                afterDescriptors = emptySet(),
                leakedThreads = leakedJvm,
                leakedNativeTasks = leakedNative,
            )
            val violations = evaluator.violations()
            val jvmLeaks = violations.filter { it.rule == ViolationRule.THREAD_LEAK_DETECTED && it.threadName == threadName }
            val dupNativeLeaks =
                violations.filter {
                    it.rule == ViolationRule.NATIVE_THREAD_LEAK_DETECTED &&
                        it.threadName == NativeTaskSnapshot.truncateLinuxComm(threadName)
                }
            assertEquals(1, jvmLeaks.size, "Expected exactly 1 THREAD_LEAK_DETECTED for $threadName, got: $violations")
            assertTrue(dupNativeLeaks.isEmpty(), "Expected no duplicate NATIVE_THREAD_LEAK_DETECTED for $threadName, got: $violations")
        } finally {
            stop.countDown()
            worker.join(5_000)
        }
    }
}
