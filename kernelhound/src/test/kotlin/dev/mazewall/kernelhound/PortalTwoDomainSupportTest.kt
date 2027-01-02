package dev.mazewall.kernelhound

import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.DomainRoutingInput
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.IoBoundaryCompanionInspection
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.NotifDecision
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.PortalExecutionDomain
import dev.mazewall.kernelhound.internal.testing.PortalTwoDomainSupport
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.kernelhound.internal.testing.effectiveLayer1Policy
import dev.mazewall.kernelhound.internal.testing.inspectOrphanFdsForRouting
import dev.mazewall.kernelhound.internal.testing.resolveDomainWithFrames
import dev.mazewall.kernelhound.internal.testing.resolveUnaffiliatedDomain
import dev.mazewall.kernelhound.internal.testing.strictestPolicy
import dev.mazewall.kernelhound.internal.testing.validateLayer1BudgetPorts
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

class PortalTwoDomainSupportTest {
    @AfterEach
    fun tearDown() {
        PortalTwoDomainSupport.clearCallbackDepthsForTest()
    }

    @Test
    fun `stack-frame classification routes callback vs worker and honors nearest frame on nested re-entry`() {
        val callbackFrame = StackTraceElement("dev.mazewall.portal.wire.PortalCallbackScope", "withWorkerCallback", "PortalCallbackScope.kt", 109)
        val brokerFrame = StackTraceElement("dev.mazewall.portal.testing.LoopbackWireBroker", "executeScopedCall", "LoopbackWireBroker.kt", 482)
        val activeCallFrame = StackTraceElement("dev.mazewall.portal.wire.PortalCallbackScope", "withActivePortalCall", "PortalCallbackScope.kt", 87)
        val userFrame = StackTraceElement("com.example.App", "doWork", "App.kt", 42)

        assertEquals(PortalExecutionDomain.HOST_CALLBACK, PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, callbackFrame, brokerFrame)))
        assertEquals(PortalExecutionDomain.WORKER, PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, brokerFrame)))
        assertEquals(PortalExecutionDomain.WORKER, PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, activeCallFrame)))
        assertNull(PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame)))

        assertEquals(
            PortalExecutionDomain.WORKER,
            PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, brokerFrame, callbackFrame, brokerFrame)),
        )
        assertEquals(
            PortalExecutionDomain.WORKER,
            PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(userFrame, activeCallFrame, callbackFrame, activeCallFrame)),
        )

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

        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            PortalTwoDomainSupport.classifyDomain(
                hasExplicitCallbackDepth = true,
                checkFramesWhenExplicitDepth = true,
            ) { listOf(userFrame) },
        )

        assertEquals(
            PortalExecutionDomain.WORKER,
            PortalTwoDomainSupport.classifyDomain(
                hasExplicitCallbackDepth = true,
                checkFramesWhenExplicitDepth = true,
            ) { listOf(userFrame, brokerFrame, callbackFrame) },
        )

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
    fun `callback depth tracks enter and exit across threads`() {
        val tid = Thread.currentThread().threadId()
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))
        PortalTwoDomainSupport.enterCallback(tid)
        assertEquals(1, PortalTwoDomainSupport.callbackDepth(tid))
        PortalTwoDomainSupport.enterCallback(tid)
        assertEquals(2, PortalTwoDomainSupport.callbackDepth(tid))
        PortalTwoDomainSupport.exitCallback(tid)
        assertEquals(1, PortalTwoDomainSupport.callbackDepth(tid))
        PortalTwoDomainSupport.exitCallback(tid)
        assertEquals(0, PortalTwoDomainSupport.callbackDepth(tid))
    }

    @Test
    fun `routing handler dispatches onCommit strictly to owning evaluator and fails closed on onInspectionExpired`() {
        val workerSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-worker")
                .diskPolicy(DiskPolicy.Forbidden())
                .build()
        val hostSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-host-callback")
                .diskPolicy(DiskPolicy.Forbidden())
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
                .diskPolicy(DiskPolicy.Forbidden())
                .build()
        val hostSpec =
            IoBoundarySpec
                .builder()
                .scopeName("portal-host-callback")
                .diskPolicy(DiskPolicy.Forbidden())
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

    @Test
    fun `passesGates combines OnUnsupportedPlatform policies using strictest precedence`() {
        val skip = OnUnsupportedPlatform.SKIP_ALWAYS
        val hybrid = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX
        val fail = OnUnsupportedPlatform.FAIL_ALWAYS

        assertEquals(skip, strictestPolicy(skip, skip))
        assertEquals(hybrid, strictestPolicy(skip, hybrid))
        assertEquals(fail, strictestPolicy(skip, fail))
        assertEquals(hybrid, strictestPolicy(hybrid, skip))
        assertEquals(hybrid, strictestPolicy(hybrid, hybrid))
        assertEquals(fail, strictestPolicy(hybrid, fail))
        assertEquals(fail, strictestPolicy(fail, skip))
        assertEquals(fail, strictestPolicy(fail, hybrid))
        assertEquals(fail, strictestPolicy(fail, fail))

        val workerSkipNoBudget =
            IoBoundarySpec
                .builder()
                .onUnsupportedPlatform(skip)
                .build()
        val hostFailWithBudget =
            IoBoundarySpec
                .builder()
                .onUnsupportedPlatform(fail)
                .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(5432)))
                .maxDbBytesTransferred(1024L)
                .build()
        val seenPlatform = mutableListOf<OnUnsupportedPlatform>()
        val seenLayer1 = mutableListOf<OnUnsupportedPlatform>()
        assertTrue(
            PortalTwoDomainSupport.passesGates(
                workerSpec = workerSkipNoBudget,
                hostCallbackSpec = hostFailWithBudget,
                checkPlatform = {
                    seenPlatform += it
                    true
                },
                checkLayer1 = {
                    seenLayer1 += it
                    true
                },
            ),
        )
        assertEquals(listOf(fail), seenPlatform)
        assertEquals(listOf(fail), seenLayer1)

        val workerHybridNoBudget =
            IoBoundarySpec
                .builder()
                .onUnsupportedPlatform(hybrid)
                .build()
        val hostSkipNoBudget =
            IoBoundarySpec
                .builder()
                .onUnsupportedPlatform(skip)
                .build()
        seenPlatform.clear()
        seenLayer1.clear()
        assertFalse(
            PortalTwoDomainSupport.passesGates(
                workerSpec = workerHybridNoBudget,
                hostCallbackSpec = hostSkipNoBudget,
                checkPlatform = {
                    seenPlatform += it
                    false
                },
                checkLayer1 = {
                    seenLayer1 += it
                    true
                },
            ),
        )
        assertEquals(listOf(hybrid), seenPlatform)
        assertTrue(seenLayer1.isEmpty())

        assertEquals(
            fail,
            effectiveLayer1Policy(
                IoBoundarySpec
                    .builder()
                    .onUnsupportedPlatform(hybrid)
                    .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(5432)))
                    .maxDbBytesTransferred(64L)
                    .build(),
                IoBoundarySpec
                    .builder()
                    .onUnsupportedPlatform(fail)
                    .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(5433)))
                    .maxDbBytesTransferred(64L)
                    .build(),
            ),
        )
    }

    @Test
    fun `unaffiliated routing handles asymmetric exec, io_uring, orphan, and descendant rules without silent fail-open`() {
        val base =
            IoBoundarySpec
                .builder()
                .forbidOrphanedAsyncIo(false)
                .allowIoUring(true)
                .descendantPolicy(DescendantPolicy.Ignore)
                .build()

        val hostExec =
            IoBoundarySpec
                .builder()
                .descendantPolicy(DescendantPolicy.ForbidExec)
                .build()
        val hostLeakExec =
            IoBoundarySpec
                .builder()
                .descendantPolicy(DescendantPolicy.InspectDescendants(forbidLeakedExecFds = true))
                .build()
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = false, isExec = true, workerSpec = base, hostCallbackSpec = hostExec),
        )
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = false, isExec = true, workerSpec = base, hostCallbackSpec = hostLeakExec),
        )
        assertEquals(
            PortalExecutionDomain.WORKER,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = false, isExec = true, workerSpec = hostExec, hostCallbackSpec = hostExec),
        )

        val hostNoUring =
            IoBoundarySpec
                .builder()
                .allowIoUring(false)
                .build()
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = true, isExec = false, workerSpec = base, hostCallbackSpec = hostNoUring),
        )
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(false, closed = true, isIoUring = true, isExec = false, workerSpec = base, hostCallbackSpec = hostNoUring),
        )

        val orphanSpec =
            IoBoundarySpec
                .builder()
                .forbidOrphanedAsyncIo(true)
                .build()
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(false, closed = true, isIoUring = false, isExec = false, workerSpec = base, hostCallbackSpec = orphanSpec),
        )
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(
                hasExplicitDepth = false,
                closed = true,
                isIoUring = false,
                isExec = false,
                workerSpec = orphanSpec,
                hostCallbackSpec = orphanSpec,
                touchedByWorker = false,
                touchedByHost = true,
            ),
        )
        assertEquals(
            PortalExecutionDomain.WORKER,
            resolveUnaffiliatedDomain(
                hasExplicitDepth = false,
                closed = true,
                isIoUring = false,
                isExec = false,
                workerSpec = orphanSpec,
                hostCallbackSpec = orphanSpec,
                touchedByWorker = true,
                touchedByHost = true,
            ),
        )

        val descendantsOnly =
            IoBoundarySpec
                .builder()
                .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = false))
                .build()
        val descendantsOrphan =
            IoBoundarySpec
                .builder()
                .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true))
                .build()
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = false, isExec = false, workerSpec = base, hostCallbackSpec = descendantsOnly),
        )
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = false, isExec = false, workerSpec = descendantsOnly, hostCallbackSpec = descendantsOrphan),
        )
        assertEquals(
            PortalExecutionDomain.WORKER,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = false, isExec = false, workerSpec = descendantsOrphan, hostCallbackSpec = descendantsOrphan),
        )
    }

    @Test
    fun `validateLayer1BudgetPorts rejects dual budgets with empty or overlapping trackedPorts and accepts disjoint ports`() {
        val noBudget = IoBoundarySpec.builder().build()
        val emptyBudget =
            IoBoundarySpec
                .builder()
                .maxDbBytesTransferred(1024L)
                .build()
        val port5432 =
            IoBoundarySpec
                .builder()
                .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(5432)))
                .maxDbBytesTransferred(1024L)
                .build()
        val port5432And6379 =
            IoBoundarySpec
                .builder()
                .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(5432, 6379)))
                .maxDbBytesTransferred(1024L)
                .build()
        val port6379 =
            IoBoundarySpec
                .builder()
                .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(6379)))
                .maxDbBytesTransferred(1024L)
                .build()

        validateLayer1BudgetPorts(noBudget, emptyBudget)
        validateLayer1BudgetPorts(port5432, port6379)
        assertThrows(IllegalArgumentException::class.java) { validateLayer1BudgetPorts(emptyBudget, port5432) }
        assertThrows(IllegalArgumentException::class.java) { validateLayer1BudgetPorts(port5432, port5432And6379) }
    }

    @Test
    fun `resolveDomainWithFrames honors frames for io_uring and explicit depth`() {
        val allowUring = IoBoundarySpec.builder().allowIoUring(true).build()
        val denyUring = IoBoundarySpec.builder().allowIoUring(false).build()
        val callbackFrame = StackTraceElement(PortalTwoDomainSupport.CALLBACK_SCOPE_CLASS, PortalTwoDomainSupport.CALLBACK_SCOPE_HOST_METHOD, "PortalCallbackScope.kt", 109)
        val workerFrame = StackTraceElement(PortalTwoDomainSupport.LOOPBACK_BROKER_CLASS, PortalTwoDomainSupport.LOOPBACK_BROKER_DISPATCH_METHOD, "LoopbackWireBroker.kt", 482)
        val input =
            DomainRoutingInput(
                isAffiliated = false,
                hasExplicitDepth = false,
                checkFramesWhenExplicit = false,
                closed = false,
                isIoUring = true,
                isExec = false,
                workerSpec = allowUring,
                hostCallbackSpec = denyUring,
            )
        assertEquals(PortalExecutionDomain.HOST_CALLBACK, resolveDomainWithFrames(input) { emptyList() })
        assertEquals(PortalExecutionDomain.WORKER, resolveDomainWithFrames(input) { listOf(workerFrame) })
        assertEquals(PortalExecutionDomain.HOST_CALLBACK, resolveDomainWithFrames(input) { listOf(callbackFrame) })
        assertEquals(
            PortalExecutionDomain.WORKER,
            resolveDomainWithFrames(input.copy(workerSpec = denyUring, hostCallbackSpec = allowUring)) { emptyList() },
        )
        val captured = AtomicInteger(0)
        assertEquals(
            PortalExecutionDomain.HOST_CALLBACK,
            resolveDomainWithFrames(input.copy(hasExplicitDepth = true, workerSpec = denyUring, hostCallbackSpec = allowUring)) {
                captured.incrementAndGet()
                emptyList()
            },
        )
        assertEquals(0, captured.get())

        val workerExecOnly =
            IoBoundarySpec
                .builder()
                .descendantPolicy(DescendantPolicy.ForbidExec)
                .build()
        val hostDescOnly =
            IoBoundarySpec
                .builder()
                .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true))
                .build()
        assertEquals(
            PortalExecutionDomain.WORKER,
            resolveUnaffiliatedDomain(false, closed = false, isIoUring = false, isExec = true, workerSpec = workerExecOnly, hostCallbackSpec = hostDescOnly),
        )
    }

    @Test
    fun `inspectOrphanFdsForRouting inspects MMAP, BIND, and LISTEN single-FD operands`() {
        val classifier = FdClassifierConfig(emptySet(), emptySet())
        for (syscall in listOf(Syscall.MMAP, Syscall.BIND, Syscall.LISTEN)) {
            assertTrue(IoBoundaryCompanionInspection.needsSingleFdInspection(syscall), "Expected single-FD inspection for $syscall")
        }
        val mmapCtx = stubContext(1L, Syscall.MMAP, longArrayOf(0L, 4096L, 1L, 2L, 0L, 0L))
        val bindCtx = stubContext(2L, Syscall.BIND, longArrayOf(0L, 0L, 0L, 0L, 0L, 0L))
        val listenCtx = stubContext(3L, Syscall.LISTEN, longArrayOf(0L, 16L, 0L, 0L, 0L, 0L))
        val execCtx = stubContext(4L, Syscall.EXECVE, longArrayOf(0L, 0L, 0L, 0L, 0L, 0L))
        val openCtx = stubContext(5L, Syscall.OPENAT, longArrayOf(0L, 0L, 0L, 0L, 0L, 0L))
        val externalChildCtx = stubContext(6L, Syscall.BIND, longArrayOf(0L, 0L, 0L, 0L, 0L, 0L), tid = Int.MAX_VALUE)

        assertTrue(inspectOrphanFdsForRouting(mmapCtx, classifier).isNotEmpty())
        assertTrue(inspectOrphanFdsForRouting(bindCtx, classifier).isNotEmpty())
        assertTrue(inspectOrphanFdsForRouting(listenCtx, classifier).isNotEmpty())
        assertTrue(inspectOrphanFdsForRouting(execCtx, classifier).isEmpty())
        assertTrue(inspectOrphanFdsForRouting(openCtx, classifier).isEmpty())
        assertTrue(inspectOrphanFdsForRouting(externalChildCtx, classifier).isEmpty())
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

    private fun stubContext(
        notifId: Long,
        syscall: Syscall = Syscall.OPENAT,
        args: LongArray = LongArray(6),
        tid: Int = ProcessHandle.current().pid().toInt(),
    ): InspectedNotifContext {
        val native = LinuxNative.snapshot()
        return InspectedNotifContext(
            notifId = notifId,
            tid = tid,
            syscall = syscall,
            syscallNumber = 257,
            args = args,
            native = native,
            fdTable = FdDescriptorTable(native),
            payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(native)),
        )
    }
}
