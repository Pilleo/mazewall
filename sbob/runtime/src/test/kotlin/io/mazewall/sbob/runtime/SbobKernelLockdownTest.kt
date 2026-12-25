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
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING, JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET),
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
                    flagInput = StartupFlagCheckInput(emptyList(), archiveProperties = emptyMap()),
                ),
                backend,
            )
        assertTrue(k0.landlockApplied)
        assertFalse(k0.ioUringRestricted)
        assertTrue(k0.seccompApplied)
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), backend.events)
        assertTrue(k0.plan.seccompPolicy.allowMmapExec)
        assertFalse(k0.plan.seccompPolicy.isSyscallAllowed(Syscall.EXECVE))
        assertTrue(k0.plan.seccompPolicy.isSyscallAllowed(Syscall.SOCKETPAIR))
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
    fun `compileStageK0 keeps W1 tempDir as a single Landlock path element`() {
        val tempDir = Path.of("/var/tmp/sbob-w1-test")
        val profile =
            sampleProfile(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                drops = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            )
        val plan = SbobPolicyCompiler.compileStageK0(profile, tempDir = tempDir)
        val writePaths = requireNotNull(plan.landlockWritePaths)
        assertTrue(tempDir in writePaths, "Expected $tempDir in $writePaths")
        assertFalse(Path.of("var") in writePaths, "Path must not be split into segments: $writePaths")
        assertFalse(Path.of("tmp") in writePaths, "Path must not be split into segments: $writePaths")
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
        assertEquals(listOf("LANDLOCK:tsync=true", "IO_URING_RESTRICT:connect=true", "SECCOMP"), v8Backend.events)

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

        val pathScopedW1Fail =
            assertThrows<SbobFailureException> {
                SbobKernelLockdown.engageStageK1(
                    StageK1Request(profile = w1Profile, writableOverridePaths = setOf(Path.of("/var/work"))),
                    abi5,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, pathScopedW1Fail.exitCode)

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

        val w2FallbackProfile =
            sampleProfile(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                drops = emptyList(),
                tsyncPolicy = LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
                overridesW2 = true,
            )
        val k1W2Fallback =
            SbobKernelLockdown.engageStageK1(
                StageK1Request(profile = w2FallbackProfile, writableOverridePaths = setOf(Path.of("/var/work"))),
                abi5,
            )
        assertFalse(k1W2Fallback.landlockTsyncApplied)
        assertTrue(k1W2Fallback.seccompTsyncApplied)
        assertTrue(Path.of("/var/work") in checkNotNull(k1W2Fallback.plan.landlockNarrowedWritePaths))
        assertTrue(Path.of("/dev/null") in checkNotNull(k1W2Fallback.plan.landlockNarrowedWritePaths))

        val entrypoint =
            SbobJvmProfile.ScopedEntrypoint(
                id = "com/acme/orders/MarkdownTool#clean()V",
                triggerType = TriggerType.AI_TOOL,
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

    @Test
    fun `Stage K0 and Stage K1 propagate denyExecute and denyTcpBind from process effects`() {
        val k0Caps =
            KernelCapabilities(
                isLinux = true,
                seccompSupported = true,
                seccompTsyncSupported = true,
                landlockSupported = true,
                landlockAbiVersion = 8,
                landlockTsyncSupported = true,
            )
        val backend = RecordingBackend(k0Caps)
        val profile =
            sampleProfile(
                required =
                    listOf(
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                    ),
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING),
                drops = listOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                tsyncPolicy = LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1,
            )

        SbobKernelLockdown.engageStageK0(
            StageK0Request(
                profile = profile,
                flagInput = StartupFlagCheckInput(emptyList(), archiveProperties = emptyMap()),
            ),
            backend,
        )
        assertEquals(1, backend.landlockCalls.size)
        val k0Call = backend.landlockCalls[0]
        assertEquals(true, k0Call.tsync)
        assertEquals(true, k0Call.denyExecute)
        assertEquals(false, k0Call.denyTcpBind)

        SbobKernelLockdown.engageStageK1(
            StageK1Request(profile),
            backend,
        )
        assertEquals(2, backend.landlockCalls.size)
        val k1Call = backend.landlockCalls[1]
        assertEquals(true, k1Call.tsync)
        assertEquals(true, k1Call.denyExecute)
        assertEquals(true, k1Call.denyTcpBind)
    }

    @Test
    fun `live backend fails closed for unsupported io_uring restriction and invalid Landlock config`() {
        val backend =
            io.mazewall.sbob.runtime.internal
                .MazewallKernelEnforcementBackend()

        val ioUringConnectErr =
            assertThrows<SbobFailureException> {
                backend.applyPerTaskIoUringRestriction(allowConnect = true)
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, ioUringConnectErr.exitCode)

        val ioUringDenyErr =
            assertThrows<SbobFailureException> {
                backend.applyPerTaskIoUringRestriction(allowConnect = false)
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, ioUringDenyErr.exitCode)

        val missingPathErr =
            assertThrows<SbobFailureException> {
                backend.applyProcessLandlockWriteAllowlist(
                    writablePaths = setOf(Path.of("/definitely/missing/sbob-landlock-path")),
                    tsync = false,
                    denyExecute = false,
                    denyTcpBind = false,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, missingPathErr.exitCode)

        org.junit.jupiter.api.Assumptions.assumeFalse(
            backend.probeCapabilities().landlockTsyncSupported,
            "Skipping non-TSYNC rejection check on TSYNC-capable kernel",
        )
        val tsyncErr =
            assertThrows<SbobFailureException> {
                backend.applyProcessLandlockWriteAllowlist(
                    writablePaths = emptySet(),
                    tsync = true,
                    denyExecute = true,
                    denyTcpBind = true,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, tsyncErr.exitCode)
    }

    @Test
    fun `Stage K0 fails closed when write allowlist requires Landlock but kernel lacks ABI v1`(
        @TempDir tmp: Path,
    ) {
        val noLandlock =
            RecordingBackend(
                KernelCapabilities(
                    isLinux = true,
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    landlockSupported = false,
                    landlockAbiVersion = 0,
                    landlockTsyncSupported = false,
                ),
            )
        val w1Profile =
            sampleProfile(
                absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING),
                drops = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            )
        val exNoLandlock =
            assertThrows<SbobFailureException> {
                SbobKernelLockdown.engageStageK0(
                    StageK0Request(w1Profile, StartupFlagCheckInput(emptyList(), archiveProperties = emptyMap())),
                    noLandlock,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, exNoLandlock.exitCode)

        val abiZero =
            RecordingBackend(
                KernelCapabilities(
                    isLinux = true,
                    seccompSupported = true,
                    seccompTsyncSupported = true,
                    landlockSupported = true,
                    landlockAbiVersion = 0,
                    landlockTsyncSupported = false,
                ),
            )
        val exAbiZero =
            assertThrows<SbobFailureException> {
                SbobKernelLockdown.engageStageK0(
                    StageK0Request(w1Profile, StartupFlagCheckInput(emptyList(), archiveProperties = emptyMap())),
                    abiZero,
                )
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, exAbiZero.exitCode)

        val w2NoOverride = sampleProfile(overridesW2 = true, absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING))
        val k0W2 =
            SbobKernelLockdown.engageStageK0(
                StageK0Request(w2NoOverride, StartupFlagCheckInput(emptyList(), archiveProperties = emptyMap())),
                noLandlock,
            )
        assertFalse(k0W2.landlockApplied)
        assertTrue(k0W2.seccompApplied)

        val missingFdInfo = tmp.resolve("missing-fdinfo")
        val missingDirEx =
            assertThrows<SbobFailureException> {
                io.mazewall.sbob.runtime.internal.MazewallKernelEnforcementBackend
                    .scanFdInfoDirForSqThread(missingFdInfo)
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, missingDirEx.exitCode)

        val cleanFdInfo = Files.createDirectories(tmp.resolve("clean-fdinfo"))
        Files.writeString(cleanFdInfo.resolve("3"), "pos:\t0\nflags:\t02\n")
        assertFalse(
            io.mazewall.sbob.runtime.internal.MazewallKernelEnforcementBackend
                .scanFdInfoDirForSqThread(cleanFdInfo),
        )
        Files.writeString(cleanFdInfo.resolve("4"), "SqThread:\t999\n")
        assertTrue(
            io.mazewall.sbob.runtime.internal.MazewallKernelEnforcementBackend
                .scanFdInfoDirForSqThread(cleanFdInfo),
        )
    }

    @Test
    fun `scoped enclave socket blocking requires all socket effects and installs read-only Landlock before Seccomp`() {
        val profile = sampleProfile(absent = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING))

        val udpDeniedOnly =
            SbobJvmProfile.ScopedEntrypoint(
                id = "tcp-only",
                triggerType = TriggerType.AI_TOOL,
                executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                handlerEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                envelopeEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                deniedEffects = listOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM),
            )
        val tcpPolicy = SbobPolicyCompiler.compileScopedEntrypointPolicy(profile, udpDeniedOnly)
        assertTrue(tcpPolicy.isSyscallAllowed(Syscall.SOCKET))
        assertTrue(tcpPolicy.isSyscallAllowed(Syscall.CONNECT))

        val datagramAllowedOnly =
            udpDeniedOnly.copy(
                id = "udp-only",
                handlerEffects = listOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM),
                envelopeEffects = listOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM),
                deniedEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET),
            )
        val udpPolicy = SbobPolicyCompiler.compileScopedEntrypointPolicy(profile, datagramAllowedOnly)
        assertTrue(udpPolicy.isSyscallAllowed(Syscall.SOCKET))
        assertTrue(udpPolicy.isSyscallAllowed(Syscall.CONNECT))

        val allSocketsDenied =
            udpDeniedOnly.copy(
                id = "no-net",
                handlerEffects = emptyList(),
                envelopeEffects = emptyList(),
                deniedEffects =
                    listOf(
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                    ),
            )
        val noNetPolicy = SbobPolicyCompiler.compileScopedEntrypointPolicy(profile, allSocketsDenied)
        assertFalse(noNetPolicy.isSyscallAllowed(Syscall.SOCKET))
        assertFalse(noNetPolicy.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(noNetPolicy.isSyscallAllowed(Syscall.SENDMSG))
        assertFalse(noNetPolicy.isSyscallAllowed(Syscall.SENDMMSG))

        val zeroNetProfile =
            sampleProfile(
                required = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                absent =
                    listOf(
                        JvmEffect.JVM_EFFECT_PROCESS_EXEC,
                        JvmEffect.JVM_EFFECT_IO_URING,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                    ),
            )
        val zeroNetK0 = SbobPolicyCompiler.compileStageK0(zeroNetProfile)
        assertEquals(emptySet<Int>(), zeroNetK0.allowedSocketDomains)
        assertFalse(zeroNetK0.seccompPolicy.isSyscallAllowed(Syscall.SOCKET))
        assertFalse(zeroNetK0.seccompPolicy.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(zeroNetK0.seccompPolicy.isSyscallAllowed(Syscall.SENDMSG))
        assertFalse(zeroNetK0.seccompPolicy.isSyscallAllowed(Syscall.SENDMMSG))
        assertTrue(zeroNetK0.seccompPolicy.isSyscallAllowed(Syscall.SOCKETPAIR))

        val abi5Backend =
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
        val zeroNetNoWriteProfile =
            zeroNetProfile.copy(
                processEffects =
                    zeroNetProfile.processEffects.copy(
                        absentAndDenied = zeroNetProfile.processEffects.absentAndDenied + JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                    ),
            )
        SbobKernelLockdown.engageStageK0(
            StageK0Request(
                profile = zeroNetNoWriteProfile,
                flagInput = StartupFlagCheckInput(emptyList(), archiveProperties = emptyMap()),
            ),
            abi5Backend,
        )
        assertEquals(false, abi5Backend.landlockCalls.single().tsync)

        val dropLastSocketProfile =
            sampleProfile(
                required = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
                absent =
                    listOf(
                        JvmEffect.JVM_EFFECT_PROCESS_EXEC,
                        JvmEffect.JVM_EFFECT_IO_URING,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                    ),
                drops = listOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
            )
        val k1LastSocket = SbobPolicyCompiler.compileStageK1(dropLastSocketProfile)
        assertFalse(k1LastSocket.seccompPolicy.isSyscallAllowed(Syscall.SOCKET))

        val order = mutableListOf<String>()
        val executor =
            ContainedThreadEnclaveExecutor(
                threadInstaller = { order.add("SECCOMP") },
                threadNamePrefix = "order-check-",
            )
        val readOnlyEntrypoint =
            udpDeniedOnly.copy(
                id = "read-only-enclave",
                deniedEffects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            )
        executor.executeWithInstallers(
            entrypoint = readOnlyEntrypoint,
            policy = tcpPolicy,
            action = { "ok" },
            landlockInstaller = { order.add("LANDLOCK_RO") },
            seccompInstaller = { order.add("SECCOMP") },
        )
        assertEquals(listOf("LANDLOCK_RO", "SECCOMP"), order)

        order.clear()
        val noFsEntrypoint =
            udpDeniedOnly.copy(
                id = "no-fs-enclave",
                deniedEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            )
        executor.executeWithInstallers(
            entrypoint = noFsEntrypoint,
            policy = tcpPolicy,
            action = { "ok" },
            landlockInstaller = { order.add("LANDLOCK_RO") },
            seccompInstaller = { order.add("SECCOMP") },
        )
        assertEquals(listOf("SECCOMP"), order)
    }

    @Test
    fun `enforces cumulative outbound network denials allowedSocketDomains and observation bounds`() {
        val splitOutboundProfile =
            sampleProfile(
                required = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                absent =
                    listOf(
                        JvmEffect.JVM_EFFECT_PROCESS_EXEC,
                        JvmEffect.JVM_EFFECT_IO_URING,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                    ),
                drops = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
            )
        val k0 = SbobPolicyCompiler.compileStageK0(splitOutboundProfile)
        assertEquals(setOf(2, 10, 16), k0.seccompPolicy.definition.allowedSocketDomains)
        val k1 = SbobPolicyCompiler.compileStageK1(splitOutboundProfile)
        assertFalse(k1.seccompPolicy.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(k1.seccompPolicy.isSyscallAllowed(Syscall.SENDMSG))
        assertFalse(k1.seccompPolicy.isSyscallAllowed(Syscall.SENDMMSG))
        assertFalse(k1.seccompPolicy.isSyscallAllowed(Syscall.SOCKET))
        assertEquals(emptySet<Int>(), k1.seccompPolicy.definition.allowedSocketDomains)

        val enclaveEntry =
            SbobJvmProfile.ScopedEntrypoint(
                id = "enclave-inherits-baseline",
                triggerType = TriggerType.WEB_ENDPOINT,
                executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                handlerEffects = emptyList(),
                envelopeEffects = emptyList(),
                deniedEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
            )
        val enclavePolicy = SbobPolicyCompiler.compileScopedEntrypointPolicy(splitOutboundProfile, enclaveEntry)
        assertFalse(enclavePolicy.isSyscallAllowed(Syscall.CONNECT))
        assertFalse(enclavePolicy.isSyscallAllowed(Syscall.SENDMSG))
        assertFalse(enclavePolicy.isSyscallAllowed(Syscall.SENDMMSG))
        assertFalse(enclavePolicy.isSyscallAllowed(Syscall.SOCKET))
        assertEquals(emptySet<Int>(), enclavePolicy.definition.allowedSocketDomains)

        assertThrows<IllegalArgumentException> { SbobObservationRecorder(maxEntriesPerCategory = -1) }
        val recorder = SbobObservationRecorder(maxEntriesPerCategory = 4)
        recorder.recordMissingClass("com/acme/Missing")
        assertTrue(recorder.toTextSummary().contains("com/acme/Missing"))
        assertTrue(recorder.toReportJson().contains("com/acme/Missing"))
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
                    entryClass = "com/acme/orders/OrderApplication",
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

    private data class LandlockCall(
        val writablePaths: Set<Path>,
        val tsync: Boolean,
        val denyExecute: Boolean,
        val denyTcpBind: Boolean,
    )

    private class RecordingBackend(
        private val caps: KernelCapabilities,
    ) : KernelEnforcementBackend {
        val events = mutableListOf<String>()
        val landlockCalls = mutableListOf<LandlockCall>()

        override fun probeCapabilities(): KernelCapabilities = caps

        override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
            events.add("SECCOMP")
        }

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
        ) {
            events.add("LANDLOCK:tsync=$tsync")
            landlockCalls.add(LandlockCall(writablePaths, tsync, denyExecute = false, denyTcpBind = false))
        }

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
            denyExecute: Boolean,
            denyTcpBind: Boolean,
        ) {
            events.add("LANDLOCK:tsync=$tsync")
            landlockCalls.add(LandlockCall(writablePaths, tsync, denyExecute, denyTcpBind))
        }

        override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
            events.add("IO_URING_RESTRICT:connect=$allowConnect")
        }

        override fun hasActiveIoUringSqPollThread(): Boolean = false
    }
}
