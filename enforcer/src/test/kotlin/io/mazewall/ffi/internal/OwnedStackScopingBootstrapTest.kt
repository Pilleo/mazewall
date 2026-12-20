package io.mazewall.ffi.internal

import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRefusal
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap
import io.mazewall.ffi.enforcer.internal.TrustedHelperAdmission
import io.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import io.mazewall.ffi.enforcer.internal.newCheckedRuntimeOwner
import io.mazewall.platform.engine.RuntimeSnapshot
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import org.junit.jupiter.api.Test
import java.nio.file.Path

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
            java.util.Optional.empty(),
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
        val owner = newCheckedRuntimeOwner(path, LiveDeploymentHandle.fromRaw(requestIdentity(path)), support)
        try {
            kotlin.test.assertIs<io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus.NotStarted>(owner.status())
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
        val base = io.mazewall.platform.engine.LinuxNative.engineIdentity as io.mazewall.platform.engine.NativeEngine
        val calls = java.util.concurrent.atomic
            .AtomicInteger()
        val stub = object : io.mazewall.platform.engine.NativeEngine by base {
            override val process = object : io.mazewall.platform.engine.NativeProcess by base.process {
                override fun gettid(): io.mazewall.platform.lifecycle.Tid {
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
            java.util.Optional.empty(),
        )
        val support = TrustedHelperSupport.reviewed(
            listOf(
                io.mazewall.enforcer.internal.execution
                .ReviewedHelperSupport(
                    java.nio.file.Path
                    .of("/not-opened/support.jar"),
                        "0".repeat(64),
                ),
            ),
            io.mazewall.enforcer.internal.execution.HelperSupportLifetime.NoWriters,
        )
        val failure = kotlin.test.assertFailsWith<CheckedBootstrapRefusal> { CheckedBootstrapRequest(path, LiveDeploymentHandle.fromRaw(identity), support).check(snapshot) }
        kotlin.test.assertEquals(io.mazewall.platform.engine.LiveFailureStatus.Unsupported, failure.failure.status)
        kotlin.test.assertEquals(io.mazewall.platform.engine.LiveFailureReason.RuntimeMismatch, failure.failure.reason)
        kotlin.test.assertEquals(0, calls.get())
    }
}

internal fun captureSynthetic257(
    runtime: ManagedRuntime,
    reviewed: io.mazewall.enforcer.api.ReviewedOperationArtifact,
    resources: io.mazewall.enforcer.api.execution.PreparedOperationResources,
    recording: RecordingCapture,
): Pair<ScopingPreparation, io.mazewall.enforcer.api.execution.PreparedStackScoping> {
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
        java.util.Optional.empty(),
    )
    val inputs = OwnedStackScopingBootstrap.captureInputs(
        LiveDeploymentHandle.fromRaw(identity),
        reviewed,
        io.mazewall.enforcer.api.execution
            .DomainLimits(1, 1),
        resources,
        listOf(entry.declaringClass, boundary.declaringClass),
        listOf(entry, boundary),
        listOf(listOf(boundary, entry)),
        io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy,
    )
    val preparation = runtime.admitScopingPreparation()
    val ready = kotlin.test.assertIs<io.mazewall.platform.engine.LiveSetup.Ready<*>>(
        invokeCaptureAdmittedForTest(runtime, preparation, inputs, recording.contexts, { _ -> Unit }, { _ -> Unit }),
    )
    return preparation to kotlin.test.assertIs<io.mazewall.enforcer.api.execution.PreparedStackScoping>(ready.value)
}
