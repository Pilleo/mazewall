package io.mazewall.sbob.runtime

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.sbob.schema.ExecutionModel
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.LandlockTsyncPolicy
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class SbobKernelLockdownTest {
    private val zeroSha = "0".repeat(64)

    @Test
    fun `executes Stage K0 and Stage K1 in strict ADR-001 order and preserves ZGC memfd`() {
        val profile =
            sampleProfile(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING),
                drops = listOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                preInit = listOf("io/netty/channel/epoll/Epoll"),
            )
        val backend =
            RecordingBackend(
                KernelCapabilities(
                    isLinux = true,
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    landlockSupported = true,
                    landlockAbiVersion = 8,
                    landlockTsyncSupported = true,
                ),
            )

        val k0 =
            SbobKernelLockdown.engageStageK0(
                StageK0Request(
                    profile = profile,
                    flagInput = StartupFlagCheckInput(emptyList(), springPropertiesContent = "spring.aot.enabled=true\n"),
                ),
                backend,
            )
        assertTrue(k0.landlockApplied)
        assertFalse(k0.ioUringRestricted)
        assertTrue(k0.seccompApplied)
        assertEquals(listOf("LANDLOCK:tsync=false", "SECCOMP"), backend.events)
        assertTrue(k0.plan.seccompPolicy.allowMmapExec)
        assertFalse(k0.plan.seccompPolicy.isSyscallAllowed(Syscall.EXECVE))
        assertEquals(SeccompAction.ACT_ERRNO(38), k0.plan.seccompPolicy.syscallActions[Syscall.IO_URING_SETUP])
        assertTrue(k0.plan.seccompPolicy.isSyscallAllowed(Syscall.MEMFD_CREATE))
        assertTrue(k0.plan.seccompPolicy.isSyscallAllowed(Syscall.FTRUNCATE))

        backend.events.clear()
        val initialized = mutableListOf<String>()
        val k1 =
            SbobKernelLockdown.engageStageK1(
                StageK1Request(
                    profile = profile,
                    phase0ClassInitializer = { initialized.add(it) },
                ),
                backend,
            )
        assertEquals(listOf("io/netty/channel/epoll/Epoll"), initialized)
        assertTrue(k1.landlockTsyncApplied)
        assertTrue(k1.seccompTsyncApplied)
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), backend.events)
        assertFalse(k1.plan.seccompPolicy.isSyscallAllowed(Syscall.BIND))
        assertFalse(k1.plan.seccompPolicy.isSyscallAllowed(Syscall.UNLINKAT))
        assertTrue(k1.plan.seccompPolicy.isSyscallAllowed(Syscall.MEMFD_CREATE))
    }

    @Test
    fun `locks down W-xor-X PROT_EXEC for GRAALVM_NATIVE and enforces io_uring ABI v8 and SqThread checks`(
        @TempDir tmp: Path,
    ) {
        val nativeIoUringProfile =
            sampleProfile(
                runtimeKind = RuntimeKind.GRAALVM_NATIVE,
                required = listOf(JvmEffect.JVM_EFFECT_NET_ACCEPT, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_IO_URING),
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                drops = listOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
            )

        val v7Backend =
            RecordingBackend(
                KernelCapabilities(
                    isLinux = true,
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    landlockSupported = true,
                    landlockAbiVersion = 5,
                    landlockTsyncSupported = false,
                ),
            )
        val needV8 =
            assertThrows<SbobFailureException> {
                SbobKernelLockdown.engageStageK0(
                    StageK0Request(
                        profile = nativeIoUringProfile,
                        flagInput = StartupFlagCheckInput(emptyList()),
                    ),
                    v7Backend,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, needV8.exitCode)

        val v8Backend =
            RecordingBackend(
                KernelCapabilities(
                    isLinux = true,
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    landlockSupported = true,
                    landlockAbiVersion = 8,
                    landlockTsyncSupported = true,
                ),
            )
        val k0 =
            SbobKernelLockdown.engageStageK0(
                StageK0Request(
                    profile = nativeIoUringProfile,
                    flagInput = StartupFlagCheckInput(emptyList()),
                ),
                v8Backend,
            )
        assertEquals(RuntimeProfile.NATIVE_IMAGE, k0.plan.runtimeProfile)
        assertFalse(k0.plan.seccompPolicy.allowMmapExec)
        assertTrue(k0.ioUringRestricted)
        assertEquals(listOf("LANDLOCK:tsync=false", "IO_URING_RESTRICT:connect=true", "SECCOMP"), v8Backend.events)

        val fdInfoDir = tmp.resolve("fdinfo")
        Files.createDirectories(fdInfoDir)
        Files.writeString(fdInfoDir.resolve("17"), "pos:\t0\nflags:\t02000002\nSqThread:\t4242\n")
        val sqPollFail =
            assertThrows<SbobFailureException> {
                SbobKernelLockdown.engageStageK1(
                    StageK1Request(profile = nativeIoUringProfile, procFdInfoDir = fdInfoDir),
                    v8Backend,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, sqPollFail.exitCode)
    }

    @Test
    fun `falls back on ABI below 8 for W1 drops, rejects W2 path-scoped K1 on ABI below 8, and compiles enclaves`() {
        val w1Profile =
            sampleProfile(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING),
                drops = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            )
        val abi5 =
            RecordingBackend(
                KernelCapabilities(
                    isLinux = true,
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    landlockSupported = true,
                    landlockAbiVersion = 5,
                    landlockTsyncSupported = false,
                ),
            )
        val k1W1 = SbobKernelLockdown.engageStageK1(StageK1Request(profile = w1Profile), abi5)
        assertFalse(k1W1.landlockTsyncApplied)
        assertTrue(k1W1.seccompTsyncApplied)
        assertFalse(k1W1.plan.seccompPolicy.isSyscallAllowed(Syscall.UNLINKAT))

        val w2Profile =
            sampleProfile(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                drops = emptyList(),
                tsyncPolicy = LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1,
                overridesW2 = true,
            )
        val pathScopedFail =
            assertThrows<SbobFailureException> {
                SbobKernelLockdown.engageStageK1(
                    StageK1Request(profile = w2Profile, writableOverridePaths = setOf(Path.of("/var/work"))),
                    abi5,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, pathScopedFail.exitCode)

        val entrypoint =
            SbobJvmProfile.ScopedEntrypoint(
                id = "com/acme/orders/MarkdownTool#clean()V",
                triggerType = TriggerType.SPRING_AI_TOOL,
                executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                handlerEffects = emptyList(),
                envelopeEffects = emptyList(),
                deniedEffects = JvmEffect.entries.toList(),
            )
        val workerPolicy = SbobPolicyCompiler.compileScopedEntrypointPolicy(w1Profile, entrypoint)
        assertFalse(workerPolicy.isSyscallAllowed(Syscall.OPENAT))
        assertFalse(workerPolicy.isSyscallAllowed(Syscall.EXECVE))
        assertFalse(workerPolicy.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(workerPolicy.isSyscallAllowed(Syscall.IO_URING_SETUP))
    }

    @Test
    fun `rejects virtual threads during Stage K0`() {
        val profile = sampleProfile()
        val backend =
            RecordingBackend(
                KernelCapabilities(
                    isLinux = true,
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    landlockSupported = true,
                    landlockAbiVersion = 8,
                    landlockTsyncSupported = true,
                ),
            )
        var captured: Throwable? = null
        val vt =
            Thread.ofVirtual().start {
                try {
                    SbobKernelLockdown.engageStageK0(
                        StageK0Request(profile, StartupFlagCheckInput(emptyList())),
                        backend,
                    )
                } catch (ex: Throwable) {
                    captured = ex
                }
            }
        vt.join()
        val err = captured as SbobFailureException
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, err.exitCode)
    }

    private fun sampleProfile(
        runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT,
        required: List<JvmEffect> = listOf(JvmEffect.JVM_EFFECT_NET_ACCEPT, JvmEffect.JVM_EFFECT_FS_READ),
        absent: List<JvmEffect> = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING),
        drops: List<JvmEffect> = emptyList(),
        preInit: List<String> = emptyList(),
        tsyncPolicy: LandlockTsyncPolicy = LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1,
        overridesW2: Boolean = false,
    ): SbobJvmProfile {
        val effectiveDrops = if (overridesW2) drops else drops
        val layout = if (runtimeKind == RuntimeKind.GRAALVM_NATIVE) listOf(PackagingLayout.NATIVE_BINARY) else listOf(PackagingLayout.FAT_JAR)
        val effectiveRequired =
            if (overridesW2) {
                required + JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE
            } else {
                required
            }
        return SbobJvmProfile(
            runtimeKind = runtimeKind,
            subject =
                SbobJvmProfile.Subject(
                    jarName = "orders.jar",
                    unsealedArchiveSha256 = zeroSha,
                    canonicalContentSha256 = zeroSha,
                    springBootVersion = "4.2.0",
                    startClass = "com/acme/orders/OrderApplication",
                    aotInitializer = "com/acme/orders/OrderApplication__ApplicationContextInitializer",
                    analysisJdk = SbobJvmProfile.AnalysisJdk("25.0.5", "linux", "amd64"),
                ),
            runtimeInvariants =
                SbobJvmProfile.RuntimeInvariants(
                    allowedPackagingLayouts = layout,
                    landlockTsyncPolicy = tsyncPolicy,
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = zeroSha,
                    allowlistSha256 = zeroSha,
                    proxyAllowlistSha256 = zeroSha,
                    phase0PreInitClasses = preInit,
                ),
            jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
            processEffects = SbobJvmProfile.ProcessEffects(effectiveRequired, absent, effectiveDrops),
        )
    }

    private class RecordingBackend(
        private val caps: KernelCapabilities,
    ) : KernelEnforcementBackend {
        val events = mutableListOf<String>()

        override fun probeCapabilities(): KernelCapabilities = caps

        override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
            events.add("SECCOMP")
        }

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
        ) {
            events.add("LANDLOCK:tsync=$tsync")
        }

        override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
            events.add("IO_URING_RESTRICT:connect=$allowConnect")
        }

        override fun hasActiveIoUringSqPollThread(): Boolean = false
    }
}
