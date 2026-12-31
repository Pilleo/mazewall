@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing

import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.syscall.Syscall
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.KernelViolation
import io.mazewall.testing.api.PortalTestProfiler
import io.mazewall.testing.api.ViolationRule
import io.mazewall.testing.internal.testing.FdDescriptorTable
import io.mazewall.testing.internal.testing.InspectedNotifContext
import io.mazewall.testing.internal.testing.IoBoundaryEvaluator
import io.mazewall.testing.internal.testing.IoEventMeta
import io.mazewall.testing.internal.testing.IoSyscallObservation
import io.mazewall.testing.internal.testing.NotifDecision
import io.mazewall.testing.internal.testing.PayloadMemoryReader
import io.mazewall.testing.internal.testing.PortalExecutionDomain
import io.mazewall.testing.internal.testing.PortalTwoDomainSupport
import io.mazewall.testing.internal.testing.TaskCorrelation
import io.mazewall.testing.internal.testing.ViolationDiagnostics
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

class PortalTwoDomainBoundaryUnitTest {
    @AfterEach
    fun tearDown() {
        PortalTwoDomainSupport.clearCallbackDepthsForTest()
    }

    @Test
    fun `stack-frame classification routes callback vs worker and honors nearest frame on nested re-entry`() {
        val callbackFrame = StackTraceElement("io.mazewall.portal.wire.PortalCallbackScope", "withWorkerCallback", "PortalCallbackScope.kt", 109)
        val brokerFrame = StackTraceElement("io.mazewall.portal.testing.LoopbackWireBroker", "executeScopedCall", "LoopbackWireBroker.kt", 482)
        val activeCallFrame = StackTraceElement("io.mazewall.portal.wire.PortalCallbackScope", "withActivePortalCall", "PortalCallbackScope.kt", 87)
        val userFrame = StackTraceElement("com.example.App", "doWork", "App.kt", 42)

        assertEquals(PortalExecutionDomain.HOST_CALLBACK, PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, callbackFrame, brokerFrame)))
        assertEquals(PortalExecutionDomain.WORKER, PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, brokerFrame)))
        assertEquals(PortalExecutionDomain.WORKER, PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, activeCallFrame)))
        assertNull(PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame)))

        // Nested re-entry: worker stub sits above withWorkerCallback -> nearest frame wins (WORKER).
        assertEquals(
            PortalExecutionDomain.WORKER,
            PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, brokerFrame, callbackFrame, brokerFrame)),
        )
        assertEquals(
            PortalExecutionDomain.WORKER,
            PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, activeCallFrame, callbackFrame, activeCallFrame)),
        )

        // Explicit callback depth skips stack capture when checkFramesWhenExplicitDepth is false.
        val capturedCount = AtomicInteger(0)
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            PortalTwoDomainSupport.classifyDomain(
                hasExplicitCallbackDepth = true,
                checkFramesWhenExplicitDepth = false,
            ) {
                capturedCount.incrementAndGet()
                emptyList()
            },
        )
        assertEquals(0, capturedCount.get())

        // Explicit callback depth still falls back to HOST_CALLBACK when no portal frames exist on stack.
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            PortalTwoDomainSupport.classifyDomain(
                hasExplicitCallbackDepth = true,
                checkFramesWhenExplicitDepth = true,
            ) { listOf(userFrame) },
        )

        // Explicit callback depth yields to WORKER when a nested executeScopedCall sits above withWorkerCallback.
        assertEquals(
            PortalExecutionDomain.WORKER,
            PortalTwoDomainSupport.classifyDomain(
                hasExplicitCallbackDepth = true,
                checkFramesWhenExplicitDepth = true,
            ) { listOf(userFrame, brokerFrame, callbackFrame) },
        )

        // Without explicit depth, stack frames still distinguish HOST_CALLBACK vs WORKER even if checkFramesWhenExplicitDepth is false.
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            PortalTwoDomainSupport.classifyDomain(
                hasExplicitCallbackDepth = false,
                checkFramesWhenExplicitDepth = false,
            ) { listOf(userFrame, callbackFrame) },
        )
        assertEquals(
            PortalExecutionDomain.WORKER,
            PortalTwoDomainSupport.classifyDomain(
                hasExplicitCallbackDepth = false,
                checkFramesWhenExplicitDepth = false,
            ) { listOf(userFrame) },
        )
    }

    @Test
    fun `wrapCallback tracks per-thread depth across return, RuntimeException, Error, and checked exceptions while skipping Object methods`() {
        val tid = Thread.currentThread().threadId()
        val observedDepths = mutableListOf<Int>()
        val runtimeBoom = IllegalStateException("callback runtime failure")
        val fatalBoom = AssertionError("callback error failure")
        val checkedBoom = IOException("callback checked failure")

        val impl =
            object : SampleCallback {
                override fun call(mode: String): String {
                    observedDepths += PortalTwoDomainSupport.callbackDepth(tid)
                    return when (mode) {
                        "ok" -> "ok"
                        "runtime" -> throw runtimeBoom
                        "error" -> throw fatalBoom
                        "checked" -> throw checkedBoom
                        else -> "other"
                    }
                }

                override fun equals(other: Any?): Boolean {
                    assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))
                    return other === this
                }

                override fun hashCode(): Int {
                    assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))
                    return 42
                }

                override fun toString(): String {
                    assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))
                    return "SampleCallbackImpl"
                }
            }

        val wrapped = PortalTestProfiler.wrapCallback(SampleCallback::class.java, impl)
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))
        assertEquals("ok", wrapped.call("ok"))
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))
        assertEquals(listOf(1), observedDepths)

        assertSame(runtimeBoom, assertThrows(IllegalStateException::class.java) { wrapped.call("runtime") })
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))

        assertSame(fatalBoom, assertThrows(AssertionError::class.java) { wrapped.call("error") })
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))

        assertSame(checkedBoom, assertThrows(IOException::class.java) { wrapped.call("checked") })
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))

        assertEquals("SampleCallbackImpl", wrapped.toString())
        assertEquals(42, wrapped.hashCode())
        assertTrue(wrapped.equals(impl))
        assertFalse(wrapped.equals("not-impl"))
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))

        assertThrows(IllegalArgumentException::class.java) {
            PortalTestProfiler.wrapCallback(NonInterfaceCallback::class.java, NonInterfaceCallback())
        }
    }

    @Test
    fun `routing handler dispatches onCommit strictly to owning evaluator and fails closed on onInspectionExpired`() {
        val workerSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-worker")
                .forbidDiskIo(enabled = true)
                .build()
        val hostSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-host-callback")
                .forbidDiskIo(enabled = true)
                .build()
        val workerEval = IoBoundaryEvaluator(workerSpec)
        val hostEval = IoBoundaryEvaluator(hostSpec)
        val corr = TaskCorrelation(1L, 10L, "caller", false, true, emptyList(), "caller")

        val domainsByNotif =
            mapOf(
                101L to PortalExecutionDomain.WORKER,
                102L to PortalExecutionDomain.HOST_CALLBACK,
                103L to PortalExecutionDomain.HOST_CALLBACK,
                104L to PortalExecutionDomain.HOST_CALLBACK,
            )
        val handler =
            PortalTwoDomainSupport.createRoutingHandler(workerEval, hostEval) { ctx ->
                val domain = domainsByNotif[ctx.notifId] ?: return@createRoutingHandler null
                val targetEval = if (domain == PortalExecutionDomain.WORKER) workerEval else hostEval
                targetEval.evaluateSyscall(
                    IoSyscallObservation(
                        syscall = Syscall.OPENAT,
                        syscallNumber = 257,
                        fdMeta = null,
                        pathOperand = "/tmp/probe-${ctx.notifId}.txt",
                        correlation = corr,
                        offsetMillis = 1.0,
                        afterScopeClose = false,
                        isScopeAffiliated = true,
                        eventMeta = IoEventMeta(tid = 10, notifId = ctx.notifId),
                    ),
                )
                domain
            }

        assertEquals(NotifDecision.Continue, handler.handle(stubContext(101L)))
        assertEquals(NotifDecision.Continue, handler.handle(stubContext(102L)))
        assertEquals(NotifDecision.Continue, handler.handle(stubContext(103L)))
        assertEquals(NotifDecision.Continue, handler.handle(stubContext(104L)))
        assertEquals(NotifDecision.ContinueUnstaged, handler.handle(stubContext(200L)))

        handler.onCommit(101L, valid = true, abortedByFault = false)
        assertEquals(1, workerEval.violations().size)
        assertEquals(0, hostEval.violations().size)

        handler.onCommit(102L, valid = false, abortedByFault = false)
        assertEquals(0, hostEval.violations().size)

        handler.onCommit(103L, valid = true, abortedByFault = false)
        assertEquals(1, hostEval.violations().size)
        assertTrue(
            hostEval
                .violations()
                .single()
                .detail
                .contains("probe-103.txt"),
        )

        handler.onInspectionExpired(104L, tid = 42, syscallNr = 257, syscallName = "openat")
        assertEquals(2, hostEval.violations().size)
        assertEquals(ViolationRule.INSPECTION_TIMEOUT, hostEval.violations().last().rule)
        assertEquals(1, workerEval.violations().size)

        // Unknown notifId fails closed to worker evaluator.
        handler.onInspectionExpired(999L, tid = 55, syscallNr = 1, syscallName = "write")
        assertEquals(2, workerEval.violations().size)
        assertEquals(ViolationRule.INSPECTION_TIMEOUT, workerEval.violations().last().rule)
    }

    @Test
    fun `activeHandleCount delta emits UNCLOSED_PORTAL_HANDLE on normal exit and does not mask block exceptions`() {
        val leaked = PortalTwoDomainSupport.checkHandleDelta(forbidUnclosedPortalHandles = true, beforeHandles = 1, afterHandles = 3)
        assertNotNull(leaked)
        assertEquals(ViolationRule.UNCLOSED_PORTAL_HANDLE, leaked!!.rule)
        assertEquals("2 unclosed @PortalHandle(s) leaked (before=1, after=3)", leaked.detail)

        assertNull(PortalTwoDomainSupport.checkHandleDelta(forbidUnclosedPortalHandles = true, beforeHandles = 2, afterHandles = 2))
        assertNull(PortalTwoDomainSupport.checkHandleDelta(forbidUnclosedPortalHandles = true, beforeHandles = 2, afterHandles = 1))
        assertNull(PortalTwoDomainSupport.checkHandleDelta(forbidUnclosedPortalHandles = false, beforeHandles = 0, afterHandles = 5))

        val workerSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-worker")
                .forbidDiskIo(enabled = true)
                .build()
        val hostSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-host-callback")
                .forbidDiskIo(enabled = true)
                .build()
        val workerEval = IoBoundaryEvaluator(workerSpec)
        val hostEval = IoBoundaryEvaluator(hostSpec)
        val corr = TaskCorrelation(1L, 10L, "caller", false, true, emptyList(), "caller")
        workerEval.evaluateSyscall(diskObs(corr, "/tmp/worker.txt"))
        hostEval.evaluateSyscall(diskObs(corr, "/tmp/host.txt"))

        val combined: List<KernelViolation> =
            PortalTwoDomainSupport.combineViolations(
                workerViolations = workerEval.violations(),
                hostCallbackViolations = hostEval.violations(),
                forbidUnclosedPortalHandles = true,
                beforeHandles = 0,
                afterHandles = 1,
            )
        assertEquals(3, combined.size)
        assertTrue(combined[0].detail.startsWith("[portal-worker] "))
        assertTrue(combined[1].detail.startsWith("[portal-host-callback] "))
        assertEquals(ViolationRule.UNCLOSED_PORTAL_HANDLE, combined[2].rule)

        val handles = AtomicInteger(0)
        val blockBoom = IllegalStateException("block failed")
        val thrown =
            assertThrows(IllegalStateException::class.java) {
                PortalTwoDomainSupport.captureHandleOutcome(
                    forbidUnclosedPortalHandles = true,
                    activeHandleCount = handles::get,
                ) {
                    handles.incrementAndGet()
                    throw blockBoom
                }
            }
        assertSame(blockBoom, thrown)
    }

    @Test
    fun `ViolationDiagnostics provides non-blank remediation hint for UNCLOSED_PORTAL_HANDLE`() {
        val hint = ViolationDiagnostics.remediationHint(ViolationRule.UNCLOSED_PORTAL_HANDLE)
        assertTrue(hint.isNotBlank())
        assertTrue(hint.contains("@PortalHandle"))
    }

    private fun diskObs(
        corr: TaskCorrelation,
        path: String,
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = Syscall.OPENAT,
            syscallNumber = 257,
            fdMeta = null,
            pathOperand = path,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta = IoEventMeta(tid = 10, notifId = 0L),
        )

    private fun stubContext(notifId: Long): InspectedNotifContext {
        val native = LinuxNative.snapshot()
        return InspectedNotifContext(
            notifId = notifId,
            tid = 10,
            syscall = Syscall.OPENAT,
            syscallNumber = 257,
            args = LongArray(6),
            native = native,
            fdTable = FdDescriptorTable(native),
            payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native)),
        )
    }

    public interface SampleCallback {
        @Throws(IOException::class)
        public fun call(mode: String): String
    }

    public class NonInterfaceCallback
}
