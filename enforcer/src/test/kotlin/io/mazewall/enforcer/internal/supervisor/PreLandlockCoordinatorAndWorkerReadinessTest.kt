package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockPlatformProvider
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.ScopingHandler
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.execution.ConfinedHelperRuntimeHarness
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.PreparedStackScoping
import io.mazewall.enforcer.internal.execution.HelperBinding
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSyntheticWithSupport
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Collections
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

internal class PreLandlockCoordinatorAndWorkerReadinessTest : ConfinedHelperRuntimeHarness() {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `uncontained coordinator retires cleanly without dispatch and rejects reuse`() {
        val unused = SupervisorSeccompNotifInstaller.UncontainedCoordinator.start()
        assertTrue(unused.isAliveForTest(), "Pre-armed coordinator should be live before close")
        unused.retire()
        assertFalse(unused.isAliveForTest(), "Unused coordinator must exit on close")

        val executedOn = AtomicReference<String?>(null)
        val isDaemon = AtomicBoolean(false)
        val isVirtual = AtomicBoolean(true)
        val finished = CountDownLatch(1)
        val used = SupervisorSeccompNotifInstaller.UncontainedCoordinator.start()
        val thread = used.dispatch {
            val current = Thread.currentThread()
            executedOn.set(current.name)
            isDaemon.set(current.isDaemon)
            isVirtual.set(current.isVirtual)
            finished.countDown()
        }
        assertTrue(finished.await(5, TimeUnit.SECONDS))
        thread.join(5000)
        assertFalse(thread.isAlive)
        assertEquals("seccomp-install-coordinator", executedOn.get())
        assertTrue(isDaemon.get())
        assertFalse(isVirtual.get())
        assertFailsWith<IllegalStateException> {
            used.dispatch {}
        }
        used.retire()
    }

    @Test
    fun `contained executors pre-arm coordinator before landlock_restrict_self and retire on failure`() {
        val appDir = Files.createDirectory(tempDir.resolve("app"))
        val beforeIds = Thread
            .getAllStackTraces()
            .keys
            .filter { it.name == "seccomp-install-coordinator" }
            .map { it.threadId() }
            .toSet()
        val real = LinuxNative.snapshot()
        val scopingPolicy = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler> = mapOf(Syscall.OPENAT to { _, _, _ -> false })
        }
        val sawPreArmed = AtomicBoolean(false)
        val sawRestrict = AtomicBoolean(false)
        SupervisorDaemonManager.getInstance().getOrSpawnSharedDaemon(real)
        Platform.setProvider(MockPlatformProvider())
        val mockNative = MockNativeEngine().apply {
            fileSystem.onFstat = { _, buf ->
                buf.writeInt(io.mazewall.ffi.Layouts.STAT_MODE_OFFSET, io.mazewall.ffi.NativeConstants.S_IFREG)
                LinuxNative.SyscallResult.Success(0L)
            }
            onSyscall = { nr, _, _, _, _, _, _ ->
                if (nr == NativeConstants.LANDLOCK_RESTRICT_SELF_NR) {
                    sawRestrict.set(true)
                    val liveNew = Thread.getAllStackTraces().keys.any {
                        it.name == "seccomp-install-coordinator" && it.threadId() !in beforeIds && it.isAlive
                    }
                    sawPreArmed.set(liveNew)
                    LinuxNative.SyscallResult.Error(1, -1L)
                } else {
                    LinuxNative.SyscallResult.Success(42L)
                }
            }
        }
        LinuxNative.setEngine(mockNative)
        val policy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(appDir)
            .build()
        var failed = false
        val worker = Thread.ofPlatform().name("pre-landlock-test-worker").start {
            try {
                ContainedExecutors.installOnCurrentThread(policy, scopingPolicy).use { receipt ->
                    receipt.requireInstalled()
                }
            } catch (_: IllegalStateException) {
                failed = true
            } catch (_: RuntimeException) {
                failed = true
            }
        }
        try {
            worker.join(5000)
            assertFalse(worker.isAlive)
            assertTrue(sawRestrict.get(), "Expected landlock_restrict_self invocation")
            assertTrue(failed, "Landlock failure must fail closed")
            assertTrue(sawPreArmed.get(), "Coordinator thread must already exist before landlock_restrict_self")
            val leaked = Thread.getAllStackTraces().keys.filter {
                it.name == "seccomp-install-coordinator" && it.threadId() !in beforeIds && it.isAlive
            }
            assertTrue(leaked.isEmpty(), "Pre-armed coordinator leaked after Landlock failure: $leaked")
        } finally {
            SupervisorDaemonManager.getInstance().stop()
            Platform.resetToDefault()
            LinuxNative.resetToDefault()
            ContainmentStateRegistry.threadState = ContainerState()
        }
    }

    @Test
    fun `validateDescriptors checks inode without re-hash while validate and transfer catch in-place tampering`() {
        val application = Files.createDirectory(tempDir.resolve("plan-app"))
        val support = Files.writeString(tempDir.resolve("support.jar"), "reviewed-bytes")
        val real = LinuxNative.snapshot()
        val policy = CanonicalPolicyArtifact.worker(
            RuntimeProfile.HOTSPOT_JIT,
            WorkerPolicyBuilder
                .denyList(RuntimeProfile.HOTSPOT_JIT)
                .allowFsRead(application)
                .allowFsRead(support)
                .build(),
        )
        val observation = HelperSecurityObservation().observeAncestry(
            Pid(ProcessHandle.current().pid().toInt()),
            real.process.gettid(),
            HelperSecurityObservation.Lineage.Bootstrap,
        )
        val resources = PreparedResourceSet.capture(policy.definition, real)
        try {
            val binding = HelperBinding(
                observation.identity.pid,
                observation.identity.startTimeTicks,
                1,
                resources.generation,
                sha256(policy.toJson().toByteArray()),
            )
            val reviewed = listOf(ReviewedHelperSupport(support, sha256("reviewed-bytes".toByteArray())))
            PreparedHelperReadPlan
                .capture(
                    policy,
                    resources,
                    binding,
                    reviewed,
                    HelperSupportLifetime.NoWriters,
                    real,
                    observation.ancestry,
                ).retireAfter { plan ->
                plan.validateDescriptors()
                plan.validate()

                // Same-inode in-place overwrite: descriptor identity stays valid, byte checks fail closed.
                Files.writeString(support, "tampered-bytes")
                plan.validateDescriptors()
                assertFails { plan.validate() }
                assertFails { plan.duplicateForTransfer(1) }

                // Atomic replace changes inode: validateDescriptors must fail immediately.
                val replacement = Files.writeString(tempDir.resolve("replacement.jar"), "reviewed-bytes")
                Files.move(replacement, support, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                assertFails { plan.validateDescriptors() }
            }
        } finally {
            resources.retire()
        }
    }

    @Test
    fun `OwnedDomain runWorker checks helper readiness before registering Live worker`() =
        withRuntime(canonical = true) { fixture ->
            val order = Collections.synchronizedList(mutableListOf<String>())
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
                ) {},
            )
            val previousPeerHook = beforePeerCredentials
            beforePeerCredentials = {
                if (Thread.currentThread().name.startsWith("mazewall-domain-") && !Thread.currentThread().name.endsWith("resource-retirement")) {
                    order.add("worker_helper_ready")
                }
                previousPeerHook()
            }
            recording.beforeRegister = {
                order.add("live_worker_register")
            }
            val callerOutcome = AtomicReference<Throwable?>()
            val caller = Thread.ofPlatform().start {
                try {
                    fixture.runtime.prepare(
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                    )
                } catch (expected: UnsupportedOperationException) {
                    callerOutcome.set(expected)
                }
            }
            try {
                completeLiveRelaySetup(fixture)
                caller.join(10_000)
            } finally {
                beforePeerCredentials = previousPeerHook
                caller.join(10_000)
            }
            assertFalse(caller.isAlive)
            val readyIndex = order.indexOf("worker_helper_ready")
            val registerIndex = order.indexOf("live_worker_register")
            assertTrue(readyIndex >= 0, "Expected worker_helper_ready observation, saw: $order")
            assertTrue(registerIndex >= 0, "Expected live_worker_register observation, saw: $order")
            assertTrue(readyIndex < registerIndex, "requireHelperReady must precede liveWorkers.register, saw: $order")
            fixture.runtime.drain(timeout)
        }

    private fun sha256(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
}
