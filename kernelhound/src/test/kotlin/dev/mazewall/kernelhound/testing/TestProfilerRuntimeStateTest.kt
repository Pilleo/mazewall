@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InspectedNotifHandler
import dev.mazewall.kernelhound.internal.testing.NotifDecision
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.RuntimeLifecycleGate
import dev.mazewall.kernelhound.internal.testing.RuntimeScopeCoordinator
import dev.mazewall.kernelhound.internal.testing.TestInspectorBridge
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMain
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.opentest4j.TestAbortedException
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class TestProfilerRuntimeStateTest {
    @Test
    fun `RuntimeScopeCoordinator composes nested handlers and modes and restores outer on exit including throw`() {
        val coord = RuntimeScopeCoordinator()
        val appliedModes = CopyOnWriteArrayList<Triple<Int, Boolean, Boolean>>()
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val events = CopyOnWriteArrayList<String>()
        val outerHandler = recordingHandler("outer", events, NotifDecision.Continue)
        val innerHandler = recordingHandler("inner", events, NotifDecision.HoldBarrier(timeoutMs = 250))
        var drainCount = 0

        assertThrows<IllegalStateException> {
            coord.withActiveScope(
                ruleMask = 1,
                forwardFutex = true,
                resetFutexCounts = false,
                handler = outerHandler,
                applyMode = { mask, futex, reset -> appliedModes.add(Triple(mask, futex, reset)) },
                drainSync = { drainCount++ },
                setActiveHandler = { activeHandler.set(it) },
            ) {
                assertEquals(outerHandler, activeHandler.get())
                coord.withActiveScope(
                    ruleMask = 4,
                    forwardFutex = false,
                    resetFutexCounts = true,
                    handler = innerHandler,
                    applyMode = { mask, futex, reset -> appliedModes.add(Triple(mask, futex, reset)) },
                    drainSync = { drainCount++ },
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    val composite = activeHandler.get()!!
                    val decision = composite.handle(dummyContext())
                    val hold = assertInstanceOf(NotifDecision.HoldBarrier::class.java, decision)
                    assertEquals(250, hold.timeoutMs)
                    composite.onCommit(42L, valid = true)

                    coord.updateCurrentScopeMode(
                        ruleMask = 8,
                        forwardFutex = false,
                        resetFutexCounts = false,
                        applyMode = { mask, futex, reset -> appliedModes.add(Triple(mask, futex, reset)) },
                    )
                    throw IllegalStateException("inner boom")
                }
            }
        }

        assertEquals(listOf("handle:outer", "handle:inner", "commit:outer:42:true", "commit:inner:42:true"), events.toList())
        assertNull(activeHandler.get())
        assertEquals(2, drainCount)
        assertEquals(
            listOf(
                Triple(1, true, false),
                Triple(5, true, true),
                Triple(9, true, false),
                Triple(1, true, false),
                Triple(0, false, false),
            ),
            appliedModes.toList(),
        )
    }

    @Test
    fun `RuntimeScopeCoordinator preserves primary exception and clears handler when interrupted during teardown`() {
        val coord = RuntimeScopeCoordinator()
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val primary = AssertionError("primary failure")
        var observedInterrupted = false

        val thrown =
            assertThrows<AssertionError> {
                try {
                    coord.withActiveScope(
                        ruleMask = 1,
                        forwardFutex = false,
                        resetFutexCounts = false,
                        handler = noopHandler(),
                        applyMode = { mask, _, _ ->
                            if (mask == 0 && Thread.currentThread().isInterrupted) {
                                throw InterruptedException("simulated teardown interrupt")
                            }
                        },
                        drainSync = {
                            if (Thread.currentThread().isInterrupted) {
                                throw InterruptedException("simulated drain interrupt")
                            }
                        },
                        setActiveHandler = { activeHandler.set(it) },
                    ) {
                        Thread.currentThread().interrupt()
                        throw primary
                    }
                } finally {
                    observedInterrupted = Thread.interrupted()
                }
            }

        assertTrue(thrown === primary, "Primary AssertionError must not be masked by teardown InterruptedException")
        assertTrue(observedInterrupted, "Interrupt flag must be preserved after scope teardown")
        assertNull(activeHandler.get(), "activeHandler must be cleared even when teardown IPC fails")
    }

    @Test
    fun `RuntimeScopeCoordinator serializes concurrent scopes across threads`() {
        val coord = RuntimeScopeCoordinator()
        val firstEntered = CountDownLatch(1)
        val allowFirstExit = CountDownLatch(1)
        val secondEntered = CountDownLatch(1)
        val activeHandler = AtomicReference<InspectedNotifHandler?>(null)
        val overlapping = AtomicBoolean(false)
        val inScope = AtomicBoolean(false)

        val t1 =
            Thread.ofPlatform().start {
                coord.withActiveScope(
                    ruleMask = 1,
                    forwardFutex = false,
                    resetFutexCounts = false,
                    handler = noopHandler(),
                    applyMode = { _, _, _ -> },
                    drainSync = {},
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    if (!inScope.compareAndSet(false, true)) overlapping.set(true)
                    firstEntered.countDown()
                    allowFirstExit.await(5L, TimeUnit.SECONDS)
                    inScope.set(false)
                }
            }

        assertTrue(firstEntered.await(5L, TimeUnit.SECONDS))
        val t2 =
            Thread.ofPlatform().start {
                coord.withActiveScope(
                    ruleMask = 2,
                    forwardFutex = true,
                    resetFutexCounts = false,
                    handler = noopHandler(),
                    applyMode = { _, _, _ -> },
                    drainSync = {},
                    setActiveHandler = { activeHandler.set(it) },
                ) {
                    if (!inScope.compareAndSet(false, true)) overlapping.set(true)
                    secondEntered.countDown()
                    inScope.set(false)
                }
            }

        assertTrue(!secondEntered.await(150L, TimeUnit.MILLISECONDS), "Second scope must wait until first exits")
        allowFirstExit.countDown()
        t1.join(5_000L)
        t2.join(5_000L)
        assertTrue(!overlapping.get(), "Concurrent scopes must not overlap")
        assertTrue(secondEntered.await(5L, TimeUnit.SECONDS))
        assertNull(activeHandler.get())
    }

    @Test
    fun `RuntimeLifecycleGate rejects post-shutdown reuse while allowing pre-start and double shutdown`() {
        val gate = RuntimeLifecycleGate()
        gate.ensureUsable()
        gate.markShutdown(hadSession = false)
        gate.ensureUsable()

        gate.markShutdown(hadSession = true)
        gate.markShutdown(hadSession = true)
        val ex = assertThrows<IllegalStateException> { gate.ensureUsable() }
        assertTrue(ex.message!!.contains("shutdown()"))
    }

    @Test
    fun `TestInspectorBridge fails pending and subsequent queries exceptionally when inspector loop crashes`() {
        val bridge = TestInspectorBridge(LinuxNative.snapshot(), Arch.current())
        val query = CompletableFuture<Map<Int, Long>>()
        bridge.pendingQueries[7L] = query
        val boom = IllegalStateException("simulated read failure")

        bridge.failLoopStateForTest(boom)

        val execEx = assertThrows<ExecutionException> { query.get(1L, TimeUnit.SECONDS) }
        assertEquals(boom, execEx.cause)
        assertTrue(bridge.pendingQueries.isEmpty())

        val lateQuery = bridge.submitFutexQuery(reqId = 8L, tids = emptyList())
        val lateEx = assertThrows<ExecutionException> { lateQuery.get(1L, TimeUnit.SECONDS) }
        assertEquals(boom, lateEx.cause)
        assertTrue(bridge.pendingQueries.isEmpty())
    }

    @Test
    fun `evaluateFeatureGate fails closed on missing Layer 1 support unless SKIP_ALWAYS`() {
        assertThrows<UnsupportedKernelFeatureException> {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                isLinux = true,
                supported = false,
                featureMessage = "Layer 1 missing",
            )
        }
        assertThrows<UnsupportedKernelFeatureException> {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = true,
                supported = false,
                featureMessage = "Layer 1 missing",
            )
        }
        assertThrows<TestAbortedException> {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_ALWAYS,
                isLinux = true,
                supported = false,
                featureMessage = "Layer 1 missing",
            )
        }
        assertTrue(
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = true,
                supported = true,
                featureMessage = "Layer 1 missing",
            ),
        )
    }

    @Test
    fun `probeSupport accepts Landlock ABI 1 through 8 and fails closed on missing requirements`() {
        val noLandlock =
            assertInstanceOf(
                TestProfilerRuntime.SupportProbeResult.Unsupported::class.java,
                TestProfilerRuntime.probeSupport(
                    isLinux = true,
                    userNotifSupported = true,
                    tsyncSupported = true,
                    landlockAbi = 0,
                    hasAddChdirNp = true,
                ),
            )
        assertTrue(
            noLandlock.featureMessage.contains(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP),
            "Expected opt-in property hint in message: ${noLandlock.featureMessage}",
        )
        assertEquals(
            TestProfilerRuntime.SupportProbeResult.Supported(TestSupervisorDaemonMain.DaemonConfinementMode.SECCOMP_BPF_ONLY),
            TestProfilerRuntime.probeSupport(
                isLinux = true,
                userNotifSupported = true,
                tsyncSupported = true,
                landlockAbi = 0,
                hasAddChdirNp = true,
                allowBpfOnlyWithoutLandlock = true,
            ),
        )
        for (abi in listOf(1, 4, 7, 8)) {
            assertEquals(
                TestProfilerRuntime.SupportProbeResult.Supported(TestSupervisorDaemonMain.DaemonConfinementMode.PRE_EXEC_LANDLOCK),
                TestProfilerRuntime.probeSupport(
                    isLinux = true,
                    userNotifSupported = true,
                    tsyncSupported = true,
                    landlockAbi = abi,
                    hasAddChdirNp = true,
                ),
                "Expected Landlock ABI v$abi to be supported",
            )
            assertEquals(
                TestProfilerRuntime.SupportProbeResult.Supported(TestSupervisorDaemonMain.DaemonConfinementMode.PRE_EXEC_LANDLOCK),
                TestProfilerRuntime.probeSupport(
                    isLinux = true,
                    userNotifSupported = true,
                    tsyncSupported = true,
                    landlockAbi = abi,
                    hasAddChdirNp = true,
                    allowBpfOnlyWithoutLandlock = true,
                ),
                "Expected Landlock ABI v$abi to prefer PRE_EXEC_LANDLOCK even with BPF-only opt-in set",
            )
        }
        assertInstanceOf(
            TestProfilerRuntime.SupportProbeResult.Unsupported::class.java,
            TestProfilerRuntime.probeSupport(
                isLinux = false,
                userNotifSupported = true,
                tsyncSupported = true,
                landlockAbi = 8,
                hasAddChdirNp = true,
            ),
        )
        assertInstanceOf(
            TestProfilerRuntime.SupportProbeResult.Unsupported::class.java,
            TestProfilerRuntime.probeSupport(
                isLinux = true,
                userNotifSupported = false,
                tsyncSupported = true,
                landlockAbi = 0,
                hasAddChdirNp = true,
                allowBpfOnlyWithoutLandlock = true,
            ),
        )
        assertInstanceOf(
            TestProfilerRuntime.SupportProbeResult.Unsupported::class.java,
            TestProfilerRuntime.probeSupport(
                isLinux = true,
                userNotifSupported = true,
                tsyncSupported = false,
                landlockAbi = 0,
                hasAddChdirNp = true,
                allowBpfOnlyWithoutLandlock = true,
            ),
        )
        assertInstanceOf(
            TestProfilerRuntime.SupportProbeResult.Unsupported::class.java,
            TestProfilerRuntime.probeSupport(
                isLinux = true,
                userNotifSupported = true,
                tsyncSupported = true,
                landlockAbi = 0,
                hasAddChdirNp = false,
                allowBpfOnlyWithoutLandlock = true,
            ),
        )
        assertInstanceOf(
            TestProfilerRuntime.SupportProbeResult.Unsupported::class.java,
            TestProfilerRuntime.probeSupport(
                isLinux = true,
                userNotifSupported = true,
                tsyncSupported = true,
                landlockAbi = 8,
                hasAddChdirNp = false,
            ),
        )
    }

    @Test
    fun `buildLaunchRequest configures read-only root Landlock, scrubbed env, and inherited FD 3`() {
        val native = LinuxNative.snapshot()
        val (parentSock, childSock) = SeqpacketSocket.createStreamPair(native)
        try {
            val cmd = listOf("/usr/bin/java", "dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMain", "--fd3")
            val req = TestProfilerRuntime.buildLaunchRequest(cmd, childSock)
            assertEquals(cmd, req.command)
            assertEquals(Path.of("/"), req.workingDir)
            assertEquals(setOf(Path.of("/")), req.readOnlyPaths)
            assertTrue(req.readWritePaths.isEmpty())
            assertEquals(mapOf("PATH" to "/usr/local/bin:/usr/bin:/bin", "LANG" to "C.UTF-8"), req.environment)
            assertTrue(req.redirectErrorStream)
            assertEquals(childSock, req.inheritedFd3)
        } finally {
            if (childSock.isLiveForIo()) childSock.close(native.fileSystem)
            if (parentSock.isLiveForIo()) parentSock.close(native.fileSystem)
        }
    }

    private fun noopHandler(): InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision = NotifDecision.Continue

            override fun onInspectionExpired(notifId: Long) = Unit
        }

    private fun recordingHandler(
        name: String,
        events: MutableList<String>,
        decision: NotifDecision,
    ): InspectedNotifHandler =
        object : InspectedNotifHandler {
            override fun handle(ctx: InspectedNotifContext): NotifDecision {
                events.add("handle:$name")
                return decision
            }

            override fun onCommit(
                notifId: Long,
                valid: Boolean,
            ) {
                events.add("commit:$name:$notifId:$valid")
            }

            override fun onInspectionExpired(notifId: Long) = Unit
        }

    private fun dummyContext(): InspectedNotifContext {
        val native = LinuxNative.snapshot()
        return InspectedNotifContext(
            notifId = 42L,
            tid = 123,
            syscall = Syscall.WRITE,
            syscallNumber = 1,
            args = LongArray(6),
            native = native,
            fdTable = FdDescriptorTable(native),
            payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native)),
        )
    }
}
