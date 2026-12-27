package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.TcpPortPolicy
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.internal.execution.CheckedAttachPhase
import io.mazewall.enforcer.internal.execution.CheckedBootstrapOrigin
import io.mazewall.enforcer.internal.execution.CheckedBootstrapState
import io.mazewall.enforcer.internal.execution.CheckedFailureLedger
import io.mazewall.enforcer.internal.execution.DomainDrainSnapshot
import io.mazewall.enforcer.internal.execution.DomainHelperState
import io.mazewall.enforcer.internal.execution.DrainLifecycle
import io.mazewall.enforcer.internal.execution.ExecutionTransition
import io.mazewall.enforcer.internal.execution.ExecutionTransitionGuard
import io.mazewall.enforcer.internal.execution.GenerationEvent
import io.mazewall.enforcer.internal.execution.GenerationLifecycle
import io.mazewall.enforcer.internal.execution.GenerationPhase
import io.mazewall.enforcer.internal.execution.ManagedRuntimePhase
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.enforcer.internal.execution.RuntimeOperationsState
import io.mazewall.enforcer.internal.execution.RuntimeScopingState
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.execution.requirePositiveTimeout
import io.mazewall.enforcer.internal.execution.requireRuntimeOpen
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.landlock.LandlockFdOutcome
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.RuntimeSnapshot
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.RejectedExecutionException
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ExecutionAcquisitionCoverageTest {
    @Test
    fun `RuntimeScopingState transitions and preserves first failures`() {
        val state = RuntimeScopingState()
        assertIs<CheckedBootstrapState.None>(state.checked)
        assertNull(state.checkedOrigin)
        assertFalse(state.checkedClaimed)
        assertEquals(CheckedAttachPhase.Awaiting, state.checkedAttachPhase)
        assertNull(state.checkedRawOwner)
        assertFalse(state.checkedUnknown)
        assertNull(state.checkedRawFailure)

        state.setCheckedUnknown(true)
        assertTrue(state.checkedUnknown)
        state.setCheckedUnknown(false)
        assertFalse(state.checkedUnknown)

        val origin = CheckedBootstrapOrigin(ScopingPreparation(InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)), Thread.currentThread())
        state.beginChecked(origin)
        assertSame(origin, state.checkedOrigin)
        assertIs<CheckedBootstrapState.Active>(state.checked)

        state.claimChecked()
        assertTrue(state.checkedClaimed)

        state.attachCheckedReducer()
        assertEquals(CheckedAttachPhase.ReducerAttached, state.checkedAttachPhase)
        assertNull(state.checkedRawOwner)

        state.setCheckedUnknown(true)
        assertTrue(state.checkedUnknown)

        val raw1 = IllegalStateException("raw1")
        val raw2 = IllegalStateException("raw2")
        state.recordCheckedRawFailure(null)
        assertNull(state.checkedRawFailure)
        state.recordCheckedRawFailure(raw1)
        state.recordCheckedRawFailure(raw2)
        assertSame(raw1, state.checkedRawFailure)
        state.clearCheckedRawFailureForTest()
        assertNull(state.checkedRawFailure)

        val attach1 = IllegalArgumentException("attach1")
        val attach2 = IllegalArgumentException("attach2")
        state.recordCheckedAttachmentFailure(attach1)
        state.recordCheckedAttachmentFailure(attach2)
        assertSame(attach1, state.checkedFailures.attachment)

        val notif1 = RuntimeException("notif1")
        val notif2 = RuntimeException("notif2")
        state.recordCheckedNotificationFailure(notif1)
        state.recordCheckedNotificationFailure(notif2)
        assertSame(notif1, state.checkedFailures.notification)

        val ledger = CheckedFailureLedger(raw1, attach1, notif1)
        assertSame(raw1, ledger.raw)
        assertSame(attach1, ledger.attachment)
        assertSame(notif1, ledger.notification)
    }

    @Test
    fun `RuntimeOperationsState enforces single baseline reservation and dispatch`() {
        val ops = RuntimeOperationsState()
        assertFalse(ops.baselineReserved)
        assertFalse(ops.baselineDispatched)
        assertFalse(ops.tryReserveDispatch())

        ops.reserveBaseline()
        assertTrue(ops.baselineReserved)
        assertFailsWith<IllegalStateException> { ops.reserveBaseline() }

        assertTrue(ops.tryReserveDispatch())
        assertTrue(ops.baselineDispatched)
        assertFalse(ops.tryReserveDispatch())
    }

    @Test
    fun `PreparedOperationResources claim rejects mismatches across policy, binding, engine, and member`(
        @TempDir dir: Path,
    ) {
        val source = Files.writeString(dir.resolve("SampleOp.java"), "package cov; public class SampleOp { public int go() { return 11; } }")
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", dir.toString(), source.toString()))
        val jar = dir.resolve("sample.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { out ->
            out.putNextEntry(JarEntry("cov/SampleOp.class"))
            out.write(Files.readAllBytes(dir.resolve("cov/SampleOp.class")))
            out.closeEntry()
        }
        val data = Files.writeString(dir.resolve("data.txt"), "abc")
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar, data).build()
        val otherPolicy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(jar).build()
        URLClassLoader(arrayOf(jar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
            val cls = loader.loadClass("cov.SampleOp")
            val resources = PreparedOperationResources.resolve(RuntimeProfile.HOTSPOT_JIT, policy, cls, setOf(data))
            try {
                val worker = CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy)
                val otherWorker = CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, otherPolicy)
                val valid = OperationBinding("cov-op", OperationAdapter.CALLABLE, resources.implementationSha256, resources.resourceGeneration, mapOf("entryPoint" to "go()I"))
                val real = LinuxNative.snapshot()

                assertFailsWith<IllegalStateException> { resources.claim(valid, worker, RuntimeSnapshot(MockNativeEngine()), 4) }
                assertFailsWith<IllegalArgumentException> { resources.claim(valid, otherWorker, real, 4) }
                assertFailsWith<IllegalArgumentException> {
                    resources.claim(
                        OperationBinding("cov-op", OperationAdapter.CALLABLE, "0".repeat(64), resources.resourceGeneration, mapOf("entryPoint" to "go()I")),
                        worker,
                        real,
                        4,
                    )
                }
                assertFailsWith<IllegalArgumentException> {
                    resources.claim(
                        OperationBinding("cov-op", OperationAdapter.CALLABLE, resources.implementationSha256, "bad-gen", mapOf("entryPoint" to "go()I")),
                        worker,
                        real,
                        4,
                    )
                }
                assertFailsWith<IllegalArgumentException> {
                    resources.claim(
                        OperationBinding("cov-op", OperationAdapter.CALLABLE, resources.implementationSha256, resources.resourceGeneration, mapOf("entryPoint" to "missing()I")),
                        worker,
                        real,
                        4,
                    )
                }
                val springWrongClass = OperationBinding(
                    "cov-op",
                    OperationAdapter.SPRING_METHOD,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("beanName" to "sampleOp", "className" to "cov.Other", "methodDescriptor" to "go()I"),
                )
                assertFailsWith<IllegalArgumentException> {
                    resources.claim(springWrongClass, worker, real, 4)
                }
                val springValid = OperationBinding(
                    "cov-op",
                    OperationAdapter.SPRING_METHOD,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("beanName" to "sampleOp", "className" to cls.name, "methodDescriptor" to "go()I"),
                )
                resources.claim(springValid, worker, real, 4)
                assertEquals("TRANSFERRED", resources.phaseNameForTest())
            } finally {
                resources.retire()
            }
        }
    }

    @Test
    fun `PreparedResourceSet validates source, read allowances, and strict read-only conflicts`(
        @TempDir dir: Path,
    ) {
        val readDir = Files.createDirectory(dir.resolve("reads"))
        val readFile = Files.writeString(readDir.resolve("input.txt"), "data")
        val writeDir = Files.createDirectory(dir.resolve("writes"))
        val outside = Files.writeString(dir.resolve("outside.txt"), "no")
        val real = LinuxNative.snapshot()
        val policy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(readDir)
            .allowFsWrite(writeDir)
            .build()
        val otherPolicy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(readDir)
            .build()
        val captured = PreparedResourceSet.capture(policy.definition, real, setOf(readFile))
        try {
            captured.requireSource(policy.definition, real)
            assertFailsWith<IllegalStateException> { captured.requireSource(policy.definition, MockNativeEngine()) }
            assertFailsWith<IllegalArgumentException> { captured.requireSource(otherPolicy.definition, real) }
            assertTrue(captured.allowsRead(readFile.toRealPath()))
            assertTrue(captured.allowsExplicitDirectoryRead(readDir.toRealPath()))
            assertFalse(captured.allowsRead(outside.toRealPath()))
            assertFalse(captured.allowsExplicitDirectoryRead(outside.toRealPath()))
        } finally {
            captured.retire()
        }

        // Strict read-only path without explicit read allowance fails closed.
        assertFailsWith<IllegalArgumentException> {
            PreparedResourceSet.capture(policy.definition, real, setOf(outside))
        }
        // Strict read-only path overlapping writable directory fails closed.
        val writeFile = Files.writeString(writeDir.resolve("mutable.txt"), "x")
        val overlap = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(writeDir)
            .allowFsWrite(writeDir)
            .build()
        assertFailsWith<IllegalArgumentException> {
            PreparedResourceSet.capture(overlap.definition, real, setOf(writeFile))
        }
        // Multiply-linked strict read-only file with writable grants fails closed.
        val linked = dir.resolve("hardlink.txt")
        Files.createLink(linked, readFile)
        assertFailsWith<IllegalArgumentException> {
            PreparedResourceSet.capture(policy.definition, real, setOf(readFile))
        }
    }

    @Test
    fun `PreparedLandlock enforces ready state, matchesRetained, error mapping, and net ABI`(
        @TempDir dir: Path,
    ) {
        val readDir = Files.createDirectory(dir.resolve("r"))
        val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(readDir).build()
        val env = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val otherEnv = InstallationEnvironment.capture(Platform.FallbackBehavior.FAIL)
        val resources = PreparedResourceSet.capture(policy.definition, env.native)
        try {
            val landlock = PreparedLandlock.allocate(resources, env, ownsResources = false)
            assertTrue(landlock.matchesRetained(resources, env))
            assertFalse(landlock.matchesRetained(resources, otherEnv))
            landlock.requireAcquisitionReady(env)
            assertFailsWith<IllegalStateException> { landlock.requireAcquisitionReady(otherEnv) }
            assertNotNull(landlock.requireAcquisitionReady())

            val outcome = landlock.mapRetainedAcquisition(LinuxNative.SyscallResult.Error(22, -22L)) {}
            assertIs<LandlockFdOutcome.Err>(outcome)

            val noLandlock = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build()
            assertNull(PreparedLandlock.prepare(noLandlock.definition, env, landlock))

            val abi = env.platform.capabilities.matrix.landlockAbiVersion
            if (abi >= 1) {
                val prepared = PreparedLandlock.prepare(policy.definition, env, landlock)
                assertSame(landlock, prepared)
                assertFailsWith<IllegalStateException> { landlock.requireAcquisitionReady(env) }
                landlock.retire()
                landlock.retire()
            }
        } finally {
            resources.retire()
        }
    }

    @Test
    fun `PreparedPath TrackedOPathSlot handles NotOpened close and duplicate open`(
        @TempDir dir: Path,
    ) {
        val file = Files.writeString(dir.resolve("slot.txt"), "ok")
        val real = LinuxNative.snapshot()
        val slot = PreparedPath.TrackedOPathSlot(real, file, "close slot", "busy")
        assertNull(slot.closeOwned())
        val opened = slot.open()
        assertFailsWith<IllegalStateException> { slot.open() }
        assertNull(slot.closeOwned())
        assertFailsWith<IllegalStateException> { opened.validate() }
        assertNull(slot.closeOwned())
        // Reopening a regular file via PreparedPath.open validates and retires cleanly.
        val direct = PreparedPath.open(file, real)
        direct.validate()
        direct.retire()
        direct.retire()
    }

    @Test
    fun `ManagedRuntimeAcquisitionOwner validates timeouts, unrelated runtime, and pure execution helpers`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        assertFailsWith<IllegalArgumentException> { owner.start(Duration.ZERO, Duration.ofSeconds(1)) }
        assertFailsWith<IllegalArgumentException> { owner.start(Duration.ofSeconds(1), Duration.ofSeconds(-1)) }
        assertNull(owner.checkedHelperSupportForTest())
        assertNull(owner.helperManagerForTest())
        assertNull(owner.helperContextForTest())
        assertFalse(owner.ownsRuntime(null))
        assertEquals(ManagedRuntimePhase.Open.toString(), "OPEN")
        assertEquals(ManagedRuntimePhase.Bootstrapping.toString(), "BOOTSTRAPPING")
        assertEquals(ManagedRuntimePhase.Draining.toString(), "DRAINING")
        assertEquals(ManagedRuntimePhase.Closed.toString(), "CLOSED")

        assertFailsWith<IllegalArgumentException> { requirePositiveTimeout(Duration.ZERO) }
        assertFailsWith<RejectedExecutionException> { requireRuntimeOpen(false) }

        assertEquals(ExecutionTransition.Dispatch, ExecutionTransitionGuard.evaluate(false, false, false, false))
        assertEquals(ExecutionTransition.InlineCurrentWorker, ExecutionTransitionGuard.evaluate(true, true, true, true))
        assertEquals(ExecutionTransition.Reject, ExecutionTransitionGuard.evaluate(true, false, true, true))

        assertEquals(DrainReport.Complete, DrainLifecycle.evaluate(true, false, listOf(DomainDrainSnapshot(true, 0, 0, null))))
        assertIs<DrainReport.Incomplete>(DrainLifecycle.evaluate(false, true, listOf(DomainDrainSnapshot(false, 1, 1, null))))

        assertEquals(GenerationPhase.Ready, GenerationLifecycle.evaluate(GenerationPhase.Preparing, GenerationEvent.Prepared))
        assertIs<GenerationPhase.Failed>(GenerationLifecycle.evaluate(GenerationPhase.Preparing, GenerationEvent.Failed(IllegalStateException("boom"))))
        assertTrue(DomainHelperState.Released().isReleased)

        assertFailsWith<IllegalArgumentException> {
            ManagedRuntime.open(RuntimeProfile.HOTSPOT_JIT, Policy.NO_EXEC_HOTSPOT, Duration.ZERO, Duration.ofSeconds(1))
        }
        assertEquals(ManagedRuntimeAcquisitionStatus.Complete(null), owner.retire(Duration.ofSeconds(1)))
        assertEquals(ManagedRuntimeAcquisitionStatus.Complete(null), owner.retire(Duration.ofSeconds(1)))
    }
}
