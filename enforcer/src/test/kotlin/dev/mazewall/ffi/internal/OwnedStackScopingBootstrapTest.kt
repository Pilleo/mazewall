@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.ffi.internal

import dev.mazewall.enforcer.api.execution.ManagedRuntime
import dev.mazewall.enforcer.internal.execution.HelperSupportLifetime
import dev.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import dev.mazewall.enforcer.internal.execution.ScopingPreparation
import dev.mazewall.ffi.enforcer.internal.CheckedBootstrapRefusal
import dev.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import dev.mazewall.ffi.enforcer.internal.TrustedHelperAdmission
import dev.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import dev.mazewall.ffi.enforcer.internal.expectedRouteSubsetFor
import dev.mazewall.ffi.enforcer.internal.newCheckedRuntimeOwner
import dev.mazewall.ffi.enforcer.internal.openRouteFor
import dev.mazewall.ffi.enforcer.internal.openatRouteFor
import dev.mazewall.ffi.enforcer.internal.requireSupportedLiveArchitecture
import dev.mazewall.ffi.enforcer.internal.resolveCheckedRoute
import dev.mazewall.platform.engine.RuntimeSnapshot
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class OwnedStackScopingBootstrapTest {
    private fun requestIdentity(path: Path): LiveStackBootstrap.LiveDeploymentIdentity {
        val agent = LiveStackBootstrap.ArtifactIdentity("agent", path.toString(), "0".repeat(64), "00", "request")
        val enforcer = LiveStackBootstrap.ArtifactIdentity("enforcer", "/not-opened/enforcer.jar", "0".repeat(64), "00", "request")
        return LiveStackBootstrap.LiveDeploymentIdentity(
            LiveStackBootstrap.Profile.CLOSED_V1,
            LiveStackBootstrap.Variant.ONLY,
            "request",
            listOf(agent, enforcer),
            emptyList(),
            emptyList(),
            "helper",
            emptyList(),
            emptyList(),
            listOf(2, 257),
        )
    }

    @Test
    fun `trusted helper support requires controlled lifetime and snapshots reviewed entries`() {
        val entry = ReviewedHelperSupport(
            Path.of("/not-opened/support.jar"),
            "a".repeat(64),
        )
        val entries = mutableListOf(entry)
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            TrustedHelperSupport.reviewed(entries, HelperSupportLifetime.Uncontrolled)
        }
        val support = TrustedHelperSupport.reviewed(
            entries,
            HelperSupportLifetime.NoWriters,
        )
        entries.clear()
        kotlin.test.assertEquals(listOf(entry), support.recipe.entries)
        kotlin.test.assertFailsWith<UnsupportedOperationException> { (support.recipe.entries as MutableList).clear() }
    }

    @Test
    fun `checked owner retains original reviewed support without starting`() {
        val path = Path.of("/not-opened/agent.so")
        val support = TrustedHelperSupport.reviewed(
            listOf(ReviewedHelperSupport(Path.of("/not-opened/support.jar"), "a".repeat(64))),
            HelperSupportLifetime.NoWriters,
        )
        val owner = newCheckedRuntimeOwner(path, LiveDeploymentHandles.of(requestIdentity(path)), support)
        try {
            kotlin.test.assertIs<dev.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus.NotStarted>(owner.status())
            kotlin.test.assertSame(support, owner.checkedHelperSupportForTest())
        } finally {
            owner.close()
        }
    }

    @Test
    fun `checked helper admission retains the observed baseline and expected support`() {
        val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
        val baseline = HelperSecurityObservation().observeAncestry(
            pid,
            Tid(pid.value),
            HelperSecurityObservation.Lineage.Bootstrap,
        )
        val support = TrustedHelperSupport.reviewed(
            listOf(ReviewedHelperSupport(Path.of("/not-opened/support.jar"), "a".repeat(64))),
            HelperSupportLifetime.NoWriters,
        )
        val admission = TrustedHelperAdmission.fromChecked(support, baseline)
        kotlin.test.assertSame(support, admission.support)
        kotlin.test.assertSame(baseline, admission.baseline)
    }

    @Test
    fun `support present checked request refuses captured non-real engine before gettid`() {
        val base = dev.mazewall.platform.engine.LinuxNative.engineIdentity as dev.mazewall.platform.engine.NativeEngine
        val calls = java.util.concurrent.atomic
            .AtomicInteger()
        val stub = object : dev.mazewall.platform.engine.NativeEngine by base {
            override val process = object : dev.mazewall.platform.engine.NativeProcess by base.process {
                override fun gettid(): dev.mazewall.platform.lifecycle.Tid {
                    calls.incrementAndGet()
                    return base.process.gettid()
                }
            }
        }
        val snapshot = RuntimeSnapshot(stub)
        val path = java.nio.file.Path
            .of("/not-opened/agent.so")
        val agent = LiveStackBootstrap.ArtifactIdentity("agent", path.toString(), "0".repeat(64), "00", "request")
        val enforcer = LiveStackBootstrap.ArtifactIdentity("enforcer", "/not-opened/enforcer.jar", "0".repeat(64), "00", "request")
        val identity = LiveStackBootstrap.LiveDeploymentIdentity(
            LiveStackBootstrap.Profile.CLOSED_V1,
            LiveStackBootstrap.Variant.ONLY,
            "request",
            listOf(agent, enforcer),
            emptyList(),
            emptyList(),
            "helper",
            emptyList(),
            emptyList(),
            listOf(2, 257),
        )
        val support = TrustedHelperSupport.reviewed(
            listOf(
                dev.mazewall.enforcer.internal.execution
                .ReviewedHelperSupport(
                    java.nio.file.Path
                    .of("/not-opened/support.jar"),
                        "0".repeat(64),
                ),
            ),
            dev.mazewall.enforcer.internal.execution.HelperSupportLifetime.NoWriters,
        )
        val failure = kotlin.test.assertFailsWith<CheckedBootstrapRefusal> { CheckedBootstrapRequest(path, LiveDeploymentHandles.of(identity), support).check(snapshot) }
        kotlin.test.assertEquals(dev.mazewall.platform.engine.LiveFailureStatus.Unsupported, failure.failure.status)
        kotlin.test.assertEquals(dev.mazewall.platform.engine.LiveFailureReason.RuntimeMismatch, failure.failure.reason)
        kotlin.test.assertEquals(0, calls.get())
    }
}

internal fun captureSynthetic257(
    runtime: ManagedRuntime,
    reviewed: dev.mazewall.enforcer.api.ReviewedOperationArtifact,
    resources: dev.mazewall.enforcer.api.execution.PreparedOperationResources,
    recording: RecordingCapture,
): Pair<ScopingPreparation, dev.mazewall.enforcer.api.execution.PreparedStackScoping> {
    val entry = resources.implementationClass.getMethod("call")
    val boundary = unixBoundaryMethod(openat = true)
    val identity = LiveStackBootstrap.LiveDeploymentIdentity(
        LiveStackBootstrap.Profile.CLOSED_V1,
        LiveStackBootstrap.Variant.ONLY,
        "not-qualified",
        emptyList(),
        emptyList(),
        emptyList(),
        "helper",
        listOf(LiveStackBootstrap.BindingTarget(1, "libnio", 0xe950), LiveStackBootstrap.BindingTarget(2, "libnio", 0xe9e0)),
        emptyList(),
        listOf(257),
    )
    val inputs = OwnedStackScopingBootstrap.captureInputs(
        LiveDeploymentHandles.of(identity),
        reviewed,
        dev.mazewall.enforcer.api.execution
            .DomainLimits(1, 1),
        resources,
        listOf(entry.declaringClass, boundary.declaringClass),
        listOf(entry, boundary),
        listOf(
            dev.mazewall.ffi.enforcer.internal
                .LiveCorridorRule(listOf(boundary, entry)),
        ),
        dev.mazewall.enforcer.api.DefaultStacktraceScopingPolicy,
    )
    val preparation = runtime.admitScopingPreparation()
    val ready = kotlin.test.assertIs<dev.mazewall.platform.engine.LiveSetup.Ready<*>>(
        invokeCaptureAdmittedForTest(runtime, preparation, inputs, recording.contexts, { }, { }),
    )
    return preparation to kotlin.test.assertIs<dev.mazewall.enforcer.api.execution.PreparedStackScoping>(ready.value)
}

class LiveRouteArchitectureTest {
    @Test
    fun `route helpers parameterize open and openat by architecture`() {
        val amd64 = Arch.AMD64
        val aarch64 = Arch.AARCH64
        val amd64Open = Syscall.OPEN.numberFor(amd64)
        val amd64Openat = Syscall.OPENAT.numberFor(amd64)
        val aarch64Openat = Syscall.OPENAT.numberFor(aarch64)

        assertEquals(amd64Open, openRouteFor(amd64))
        assertEquals(amd64Openat, openatRouteFor(amd64))
        assertEquals(listOf(amd64Open, amd64Openat), expectedRouteSubsetFor(amd64))
        assertEquals(Syscall.OPEN, resolveCheckedRoute(amd64Open, amd64))
        assertEquals(Syscall.OPENAT, resolveCheckedRoute(amd64Openat, amd64))

        assertNull(openRouteFor(aarch64))
        assertEquals(aarch64Openat, openatRouteFor(aarch64))
        assertEquals(listOf(aarch64Openat), expectedRouteSubsetFor(aarch64))
        assertEquals(Syscall.OPENAT, resolveCheckedRoute(aarch64Openat, aarch64))
        assertFailsWith<IllegalStateException> {
            resolveCheckedRoute(amd64Open, aarch64)
        }
        assertFailsWith<UnsupportedOperationException> {
            requireSupportedLiveArchitecture(aarch64)
        }
    }
}
