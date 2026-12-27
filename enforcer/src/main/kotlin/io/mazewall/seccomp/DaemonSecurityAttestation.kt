package io.mazewall.seccomp

import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.landlock.Landlock
import io.mazewall.landlock.LandlockAbiProfile
import io.mazewall.landlock.LandlockApplier
import io.mazewall.landlock.LandlockFdOutcome
import io.mazewall.landlock.LandlockRestrictOutcome
import io.mazewall.landlock.LandlockRuleset
import io.mazewall.landlock.RulesetState
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.platform.syscall.Syscall
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path

/**
 * Installs and attests process-wide (`TSYNC`) self-confinement for `USER_NOTIF` daemons and helpers.
 *
 * When [installReadOnlyLandlock] is enabled, read-only Landlock over `/` is enforced strictly
 * before Seccomp (ADR-001). When [verifyProcTaskStatus] is enabled, the pre-install
 * `Seccomp_filters` count is captured and every live OS thread in `/proc/self/task/<tid>/status`
 * must show `NoNewPrivs == 1`, `Seccomp == 2`, and `Seccomp_filters >= before + 1`.
 * Helpers whose manifest-only Landlock ruleset intentionally denies `/proc` pass
 * `verifyProcTaskStatus = false` and are attested via `prctl` plus live negative probes.
 */
@MazewallInternal
public object DaemonSecurityAttestation {
    public fun lockAndInstall(
        engine: NativeEngine,
        arch: Arch,
        role: UserNotifDaemonRole,
        hostTargetPid: Int? = null,
        hostTargetPgid: Int? = null,
        installReadOnlyLandlock: Boolean = true,
        lockNonDumpable: Boolean = true,
        verifyProcTaskStatus: Boolean = true,
    ) {
        check(!Thread.currentThread().isVirtual) {
            "Daemon self-confinement installation (${role.name}) requires a platform thread"
        }
        val beforeFilters =
            if (verifyProcTaskStatus) {
                parseStatusInt(Files.readString(Path.of("/proc/self/status")), "Seccomp_filters")
            } else {
                0
            }
        if (lockNonDumpable) {
            engine.process.prctl(PrctlCommand.SetDumpable(false)).getOrThrow("prctl(PR_SET_DUMPABLE, 0)")
            val dumpable = engine.process.prctl(PrctlCommand.GetDumpable).getOrThrow("prctl(PR_GET_DUMPABLE)")
            check(dumpable == 0L) {
                "Daemon PR_GET_DUMPABLE remained $dumpable after PR_SET_DUMPABLE(0) for ${role.name}"
            }
        }
        if (installReadOnlyLandlock) {
            val abi = Landlock.getAbiVersion(engine)
            val profile = LandlockAbiProfile(abi)
            if (!profile.isSupported) {
                throw UnsupportedKernelFeatureException(
                    "Daemon read-only Landlock requires Landlock ABI v${LandlockAbiProfile.ABI_MIN}+ (got $abi) for ${role.name}",
                )
            }
            if (!profile.supportsTsync) {
                throw UnsupportedKernelFeatureException(
                    "Daemon read-only Landlock requires ABI v${LandlockAbiProfile.ABI_TSYNC} (LANDLOCK_RESTRICT_SELF_TSYNC) " +
                        "for multi-threaded JVM confinement of ${role.name}; kernel supports ABI v$abi.",
                )
            }
            installReadOnlyLandlock(engine, profile.abi)
        }
        val program = UserNotifDaemonSeccompComposer.compile(arch, role, hostTargetPid, hostTargetPgid)
        SubprocessSeccompComposer.withPreparedProgram(program, engine) { sockFprog ->
            val _ = PureJavaBpfEngine.installFilter(arch, sockFprog, SeccompInstallMode.ProcessWideTsync, native = engine)
        }
        attest(
            engine = engine,
            arch = arch,
            role = role,
            minExpectedFilters = beforeFilters + 1,
            expectNonDumpable = lockNonDumpable,
            verifyProcTaskStatus = verifyProcTaskStatus,
            expectNetworkDenied = true,
        )
    }

    internal fun installReadOnlyLandlock(
        engine: NativeEngine,
        abi: Int,
    ) {
        val profile = LandlockAbiProfile(abi)
        require(profile.isSupported) { "Landlock ABI must be >= ${LandlockAbiProfile.ABI_MIN} (got $abi)" }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val rulesetFd =
                    when (val created = LandlockApplier.createRuleset(profile, profile.fullFsAccessMask(), native = engine)) {
                        is LandlockFdOutcome.Ok -> created.fd
                        is LandlockFdOutcome.Err -> error("Daemon read-only landlock_create_ruleset failed (errno=${created.errno})")
                    }
                rulesetFd.use(engine.fileSystem) { ruleset ->
                    val rootFd =
                        engine.fileSystem
                            .open(
                                arena.allocateFrom("/"),
                                OpenFlags(NativeConstants.O_PATH or NativeConstants.O_CLOEXEC),
                            ).getFdOrThrow("open(/) for daemon read-only Landlock", FileDescriptorRole.OPath)
                    rootFd.use(engine.fileSystem) { root ->
                        enforceReadOnlyRoot(engine, ruleset, root, profile)
                    }
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun enforceReadOnlyRoot(
        engine: NativeEngine,
        ruleset: FileDescriptor<FileDescriptorRole.Ruleset, io.mazewall.platform.fd.FdState.Open, io.mazewall.platform.fd.FdOwnership.Owned>,
        root: FileDescriptor<FileDescriptorRole.OPath, io.mazewall.platform.fd.FdState.Open, io.mazewall.platform.fd.FdOwnership.Owned>,
        profile: LandlockAbiProfile,
    ) {
        val rules = LandlockRuleset<RulesetState.Building>(ruleset, engine)
        val readOnly = profile.readOnlyMask(directory = true)
        when (val added = Landlock.addRuleToRuleset(rules, root, readOnly)) {
            Landlock.AddRuleResult.Success -> Unit
            is Landlock.AddRuleResult.Error ->
                error("Daemon read-only landlock_add_rule(/) failed (errno=${added.errno})")
        }
        if (!profile.supportsTsync) {
            throw UnsupportedKernelFeatureException(
                "Daemon read-only Landlock requires ABI v${LandlockAbiProfile.ABI_TSYNC} (LANDLOCK_RESTRICT_SELF_TSYNC); " +
                    "kernel supports ABI v${profile.abi}.",
            )
        }
        when (val enforced = LandlockApplier.enforce(rules, profile, processWide = true)) {
            is LandlockRestrictOutcome.Ok -> Unit
            is LandlockRestrictOutcome.Err ->
                error("Daemon read-only landlock_restrict_self failed (errno=${enforced.errno})")
        }
    }

    public fun attest(
        engine: NativeEngine,
        arch: Arch,
        role: UserNotifDaemonRole,
        minExpectedFilters: Int = 1,
        expectNonDumpable: Boolean = true,
        verifyProcTaskStatus: Boolean = true,
        expectNetworkDenied: Boolean = true,
    ) {
        check(!Thread.currentThread().isVirtual) {
            "Daemon security attestation (${role.name}) requires a platform thread"
        }
        if (expectNonDumpable) {
            val dumpable = engine.process.prctl(PrctlCommand.GetDumpable).getOrThrow("prctl(PR_GET_DUMPABLE)")
            check(dumpable == 0L) {
                "Daemon ${role.name} is dumpable (PR_GET_DUMPABLE=$dumpable)"
            }
        }
        if (verifyProcTaskStatus) {
            val _ = verifyAllThreadsStatus(role, minExpectedFilters)
        } else {
            verifyViaPrctlAndProcDenial(engine, arch, role)
        }
        probeDeniedSyscalls(engine, arch, role, expectNetworkDenied)
    }

    private fun verifyViaPrctlAndProcDenial(
        engine: NativeEngine,
        arch: Arch,
        role: UserNotifDaemonRole,
    ) {
        val prctlNr = Syscall.PRCTL.numberFor(arch).toLong()
        val nnp =
            engine.raw.syscall(
                prctlNr,
                NativeArg.LongArg(NativeConstants.PR_GET_NO_NEW_PRIVS.toLong()),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
            )
        check(nnp is LinuxNative.SyscallResult.Success && nnp.value == 1L) {
            "Daemon ${role.name} missing PR_GET_NO_NEW_PRIVS=1 (got $nnp)"
        }
        val seccomp =
            engine.raw.syscall(
                prctlNr,
                NativeArg.LongArg(NativeConstants.PR_GET_SECCOMP.toLong()),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
            )
        check(seccomp is LinuxNative.SyscallResult.Success && seccomp.value == 2L) {
            "Daemon ${role.name} missing PR_GET_SECCOMP=2 (got $seccomp)"
        }
        NativeArena.ofConfined().use { arena ->
            val procOpen =
                engine.fileSystem.open(
                    arena.allocateFrom("/proc/self/task"),
                    OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_DIRECTORY or NativeConstants.O_CLOEXEC),
                )
            check(procOpen is LinuxNative.SyscallResult.Error && procOpen.errno == NativeConstants.EACCES) {
                "Daemon ${role.name} negative Landlock probe open(/proc/self/task) did not return EACCES (got $procOpen)"
            }
        }
    }

    internal fun verifyAllThreadsStatus(
        role: UserNotifDaemonRole,
        minExpectedFilters: Int,
        taskDir: Path = Path.of("/proc/self/task"),
    ): Int {
        var verifiedThreads = 0
        Files.newDirectoryStream(taskDir).use { stream ->
            for (entry in stream) {
                val statusPath = entry.resolve("status")
                val text =
                    try {
                        Files.readString(statusPath)
                    } catch (_: NoSuchFileException) {
                        continue
                    }
                verifySingleThreadStatus(role, entry.fileName.toString(), text, minExpectedFilters)
                verifiedThreads++
            }
        }
        check(verifiedThreads > 0) {
            "Daemon ${role.name} attestation verified zero OS threads in $taskDir"
        }
        return verifiedThreads
    }

    internal fun verifySingleThreadStatus(
        role: UserNotifDaemonRole,
        tid: String,
        statusText: String,
        minExpectedFilters: Int,
    ) {
        val noNewPrivs = parseStatusInt(statusText, "NoNewPrivs")
        val seccomp = parseStatusInt(statusText, "Seccomp")
        val filters = parseStatusInt(statusText, "Seccomp_filters")
        check(noNewPrivs == 1) {
            "Daemon ${role.name} tid=$tid missing NoNewPrivs=1 (actual=$noNewPrivs)"
        }
        check(seccomp == 2) {
            "Daemon ${role.name} tid=$tid missing Seccomp=2 (actual=$seccomp)"
        }
        check(filters >= minExpectedFilters) {
            "Daemon ${role.name} tid=$tid has Seccomp_filters=$filters (expected >= $minExpectedFilters)"
        }
    }

    private fun parseStatusInt(
        statusText: String,
        key: String,
    ): Int {
        val prefix = "$key:"
        val line =
            statusText.lineSequence().firstOrNull { it.startsWith(prefix) }
                ?: error("Missing $key field in thread status")
        return line.removePrefix(prefix).trim().toInt()
    }

    private fun probeDeniedSyscalls(
        engine: NativeEngine,
        arch: Arch,
        role: UserNotifDaemonRole,
        expectNetworkDenied: Boolean,
    ) {
        val ioUringNr = Syscall.IO_URING_SETUP.numberFor(arch)
        if (ioUringNr >= 0) {
            requireEperm(
                role,
                "io_uring_setup",
                engine.raw.syscall(ioUringNr.toLong(), NativeArg.LongArg(0L), NativeArg.LongArg(0L)),
            )
        }
        val memfdNr = Syscall.MEMFD_CREATE.numberFor(arch)
        if (memfdNr >= 0) {
            NativeArena.ofConfined().use { arena ->
                requireEperm(
                    role,
                    "memfd_create",
                    engine.raw.syscall(
                        memfdNr.toLong(),
                        NativeArg.MemoryArg(arena.allocateFrom("")),
                        NativeArg.LongArg(0L),
                    ),
                )
            }
        }
        if (expectNetworkDenied) {
            val socketNr = Syscall.SOCKET.numberFor(arch)
            if (socketNr >= 0) {
                requireEperm(
                    role,
                    "socket(AF_INET)",
                    engine.raw.syscall(
                        socketNr.toLong(),
                        NativeArg.LongArg(NativeConstants.AF_INET.toLong()),
                        NativeArg.LongArg(NativeConstants.SOCK_STREAM.toLong()),
                        NativeArg.LongArg(0L),
                    ),
                )
            }
        }
    }

    private fun requireEperm(
        role: UserNotifDaemonRole,
        probe: String,
        result: LinuxNative.SyscallResult<*, *>,
    ) {
        check(result is LinuxNative.SyscallResult.Error<*> && result.errno == NativeConstants.EPERM) {
            "Daemon ${role.name} negative probe $probe did not return EPERM (got $result)"
        }
    }
}
