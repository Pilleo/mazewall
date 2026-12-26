@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.compiler

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.MazewallProfiler
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.ObservationCorrelation
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileIntegrity
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.ProfileOptions
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.SandboxedProcessOutcome
import io.mazewall.profiler.api.SubprocessIoUringMode
import io.mazewall.profiler.api.SubprocessProfileOptions
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.api.evidenceDigest
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

class SubprocessSpecCompilerTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `MazewallProfiler open rejects SUBPROCESS_USER_NOTIF and options defend arrays`() {
        assertThrows(IllegalArgumentException::class.java) {
            MazewallProfiler.open(ProfileOptions(strategy = ProfileStrategy.SUBPROCESS_USER_NOTIF))
        }

        val inputBytes = byteArrayOf(1, 2, 3)
        val options =
            SubprocessProfileOptions
                .builder()
                .timeout(Duration.ofSeconds(10))
                .postExitDrainGrace(Duration.ofSeconds(1))
                .maxObservations(500)
                .maxOutputBytes(4096)
                .stdinBytes(inputBytes)
                .ioUringMode(SubprocessIoUringMode.DENY)
                .build()
        inputBytes[0] = 99
        assertArrayEquals(byteArrayOf(1, 2, 3), options.stdinBytes)
        val copyOut = options.stdinBytes
        copyOut[1] = 88
        assertArrayEquals(byteArrayOf(1, 2, 3), options.stdinBytes)

        val outcome = SandboxedProcessOutcome(0, false, byteArrayOf(4), byteArrayOf(5), stdoutTruncated = false, stderrTruncated = true)
        assertNotEquals(options.toString(), outcome.toString())
    }

    @Test
    fun `compiles proc sysinfo strips baseline drops ENOENT and scripts and enforces ceiling`() {
        val fakeBin = createDummyElf(tempDir.resolve("bin/app"))
        val helperElf = createDummyElf(tempDir.resolve("bin/helper"))
        val scriptSh = tempDir.resolve("bin/helper.sh").apply {
            Files.createDirectories(parent)
            Files.writeString(this, "#!/bin/sh\necho hi\n")
        }
        val readData = tempDir.resolve("data/config.yaml").apply {
            Files.createDirectories(parent)
            Files.writeString(this, "k: v")
        }
        val existingWriteFile = tempDir.resolve("work/out.log").apply {
            Files.createDirectories(parent)
            Files.writeString(this, "ok")
        }
        val deletedTempInWork = tempDir.resolve("work/sub/deleted.tmp")
        Files.createDirectories(deletedTempInWork.parent)

        val base =
            MazewallProcess
                .builder(fakeBin, "arg\$one", "\"quoted\"")
                .workingDir(tempDir.resolve("work"))
                .env("SECRET_TOKEN", "super-secret-value")
                .buildSpec()

        val missingTxt = tempDir.resolve("missing.txt").toString()
        val corr = ObservationCorrelation(1, Tid(1))
        val observations =
            listOf(
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/proc/cpuinfo"), openFlags = 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0)),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/proc/self/maps"), openFlags = 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0)),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/dev/fd/999"), openFlags = 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0)),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/dev/null"), openFlags = 1, openFlagsEvidence = OpenFlagsEvidence.Complete(1)),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf("/etc/ld.so.cache"), openFlags = 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0)),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf(fakeBin.toString()), openFlags = 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0)),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf(missingTxt), openFlags = 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0)),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "OPENAT", paths = listOf(readData.toString()), openFlags = 0, openFlagsEvidence = OpenFlagsEvidence.Complete(0)),
                ProfileObservation.Syscall(
                    corr,
                    ObservationSource.USER_NOTIF,
                    "OPENAT",
                    paths = listOf(existingWriteFile.toString()),
                    openFlags = 1,
                    openFlagsEvidence = OpenFlagsEvidence.Complete(1),
                ),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "UNLINKAT", paths = listOf(deletedTempInWork.toString())),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "EXECVE", paths = listOf(helperElf.toString())),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "EXECVE", paths = listOf(scriptSh.toString())),
                ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, NetworkEndpoint("127.0.0.1", 8080)),
                ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, NetworkEndpoint("169.254.169.254", 80)),
            )

        val bob = BobCompiler.compileObservations(observations)
        val env = ProfileEnvironment("6.12.0", EbpfLoad.Denied("unprivileged"), ioUringDisabled = true)
        val coverage =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "test",
                observations = observations,
                droppedEvents = 0,
                drainComplete = true,
                environment = env,
                deniedIoUringAttempts = 1,
            )

        val result = ProfilingResult(Unit, bob, emptyMap(), coverage, observations)
        val compiled = result.toProcessSandboxSpec(base)
        val offline = ProfileDocument.fromJson(result.toProfileDocumentJson()).toProcessSandboxSpec(base)

        assertEquals(compiled.spec, offline.spec)
        assertEquals(ProcAccess.BASIC_SYSINFO, compiled.spec.procAccess)
        assertEquals(ProcessNetworkPolicy.AllowTcpConnect(setOf(80, 8080)), compiled.spec.networkPolicy)
        assertEquals(setOf(readData.toRealPath()), compiled.spec.readOnlyPaths)
        assertEquals(setOf(existingWriteFile.toRealPath(), deletedTempInWork.parent.toRealPath()), compiled.spec.readWritePaths)
        assertEquals(setOf(helperElf.toRealPath()), compiled.spec.extraExecutables)
        assertTrue(compiled.warnings.any { "/proc/self/maps" in it })
        assertTrue(compiled.warnings.any { "ENOENT" in it })
        assertTrue(compiled.warnings.any { "#! script" in it })
        assertTrue(compiled.warnings.any { "IMDS" in it })
        assertTrue(compiled.warnings.any { "io_uring" in it })

        val dsl = compiled.toDsl()
        assertFalse(dsl.contains("super-secret-value"))
        assertTrue(dsl.contains(""".env("SECRET_TOKEN", "<redacted>")"""))
        assertTrue(dsl.contains("ProcessNetworkPolicy.AllowTcpConnect(setOf(80, 8080))"))
        assertTrue(dsl.contains("arg\\\$one"))
        assertTrue(dsl.contains("""\"quoted\""""))
    }

    @Test
    fun `refuses incomplete coverage unsafe proc writes broad promotion ceiling and uncompilable UDP unless fallback enabled`() {
        val fakeBin = createDummyElf(tempDir.resolve("bin/app2"))
        val base = MazewallProcess.builder(fakeBin).workingDir(tempDir).buildSpec()
        val completeEnv = ProfileEnvironment("6.12.0", EbpfLoad.Denied("test"), ioUringDisabled = true)
        val completeCov = ProfilingCoverage.inferSubprocess("test", emptyList(), 0, true, completeEnv)

        assertThrows(IncompleteProfileException::class.java) {
            ProfilingResult(Unit, BillOfBehavior(), emptyMap(), ProfilingCoverage.absent()).toProcessSandboxSpec(base)
        }

        val procWriteBob = BillOfBehavior(fsWritePaths = setOf("/proc/sys/kernel/hostname"))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(procWriteBob, completeCov.withTestBound(procWriteBob), base)
        }

        val rootTmpWrite = BillOfBehavior(fsWritePaths = setOf("/tmp/nonexistent-root-drop-${System.nanoTime()}.txt"))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(rootTmpWrite, completeCov.withTestBound(rootTmpWrite), base)
        }

        val udpBob = BillOfBehavior(connects = setOf(NetworkEndpoint("udp:127.0.0.53", 53)))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(udpBob, completeCov.withTestBound(udpBob), base, allowUnrestrictedNetworkFallback = false)
        }
        val fallback = SubprocessSpecCompiler.compile(udpBob, completeCov.withTestBound(udpBob), base, allowUnrestrictedNetworkFallback = true)
        assertEquals(ProcessNetworkPolicy.Unrestricted, fallback.spec.networkPolicy)
        assertTrue(fallback.warnings.any { "Unrestricted" in it })

        val symlinkToTmp = tempDir.resolve("link-leaf")
        Files.createSymbolicLink(symlinkToTmp, Path.of("/tmp"))
        val symTmpBob = BillOfBehavior(fsWritePaths = setOf(symlinkToTmp.toString()))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(symTmpBob, completeCov.withTestBound(symTmpBob), base)
        }

        val realTargetDir = Files.createDirectories(tempDir.resolve("real-data"))
        val realTargetFile = Files.writeString(realTargetDir.resolve("target.log"), "ok")
        val linkDir = Files.createDirectories(tempDir.resolve("link-holder"))
        val fileSymlink = linkDir.resolve("current.log")
        Files.createSymbolicLink(fileSymlink, realTargetFile)
        val fileSymBob = BillOfBehavior(fsWritePaths = setOf(fileSymlink.toString()))
        val fileSymCompiled = SubprocessSpecCompiler.compile(fileSymBob, completeCov.withTestBound(fileSymBob), base)
        assertEquals(setOf(realTargetFile.toRealPath()), fileSymCompiled.spec.readWritePaths)

        // PreConnectedProxy must never be silently downgraded to DenyAll; raw TCP/UDP connects must fail closed.
        val socketPairBase =
            MazewallProcess
                .builder(fakeBin)
                .workingDir(tempDir)
                .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
                .buildSpec()
        val preservedPair = SubprocessSpecCompiler.compile(BillOfBehavior(), completeCov.withTestBound(BillOfBehavior()), socketPairBase)
        assertEquals(ProcessNetworkPolicy.PreConnectedProxy.SocketPair, preservedPair.spec.networkPolicy)
        assertTrue(preservedPair.toDsl().contains("ProcessNetworkPolicy.PreConnectedProxy.SocketPair"))

        val unixProxyBase =
            MazewallProcess
                .builder(fakeBin)
                .workingDir(tempDir)
                .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(tempDir.resolve("envoy.sock")))
                .buildSpec()
        val preservedUnix = SubprocessSpecCompiler.compile(BillOfBehavior(), completeCov.withTestBound(BillOfBehavior()), unixProxyBase)
        assertEquals(unixProxyBase.networkPolicy, preservedUnix.spec.networkPolicy)
        assertTrue(preservedUnix.toDsl().contains("ProcessNetworkPolicy.PreConnectedProxy.UnixSocket("))

        val tcpAttemptBob = BillOfBehavior(connects = setOf(NetworkEndpoint("127.0.0.1", 443)))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(tcpAttemptBob, completeCov.withTestBound(tcpAttemptBob), socketPairBase, allowUnrestrictedNetworkFallback = false)
        }
    }

    @Test
    fun `classifySpecialPath normalizes proc bypasses and handles non-literal hosts and shebang scripts`() {
        assertEquals(ProcClassification.RefuseUnsafeProc, SubprocessSpecCompiler.classifySpecialPath("//proc/self/mem", AccessIntent.WRITE))
        assertEquals(ProcClassification.RefuseUnsafeProc, SubprocessSpecCompiler.classifySpecialPath("/tmp/../proc/self/mem", AccessIntent.WRITE))
        assertEquals(ProcClassification.IgnoredStdio, SubprocessSpecCompiler.classifySpecialPath("//dev/fd/3", AccessIntent.READ))
        assertEquals(ProcClassification.BasicSysinfo, SubprocessSpecCompiler.classifySpecialPath("/tmp/../proc/cpuinfo", AccessIntent.READ))

        val shebang = tempDir.resolve("script.sh")
        Files.writeString(shebang, "#!/bin/sh\necho ok\n")
        val base =
            MazewallProcess
                .builder(shebang)
                .workingDir(tempDir)
                .buildSpec()
        val bob = BillOfBehavior(connects = setOf(NetworkEndpoint("example.invalid", 443)))
        val completeEnv = ProfileEnvironment("6.12.0", EbpfLoad.Denied("test"), ioUringDisabled = true)
        val completeCov = ProfilingCoverage.inferSubprocess("test", emptyList(), 0, true, completeEnv)
        val compiled = SubprocessSpecCompiler.compile(bob, completeCov.withTestBound(bob), base, allowUnrestrictedNetworkFallback = true)
        assertEquals(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)), compiled.spec.networkPolicy)

        val procLink = tempDir.resolve("proc-mem-link")
        Files.createSymbolicLink(procLink, Path.of("/proc/self/mem"))
        val procLinkWriteBob = BillOfBehavior(fsWritePaths = setOf(procLink.toString()))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(procLinkWriteBob, completeCov.withTestBound(procLinkWriteBob), base)
        }

        val procCpuLink = tempDir.resolve("proc-cpu-link")
        Files.createSymbolicLink(procCpuLink, Path.of("/proc/cpuinfo"))
        val procMapsLink = tempDir.resolve("proc-maps-link")
        Files.createSymbolicLink(procMapsLink, Path.of("/proc/self/maps"))
        val procReadBob = BillOfBehavior(opens = setOf(procCpuLink.toString(), procMapsLink.toString()))
        val procReadCompiled = SubprocessSpecCompiler.compile(procReadBob, completeCov.withTestBound(procReadBob), base)
        assertEquals(ProcAccess.BASIC_SYSINFO, procReadCompiled.spec.procAccess)
        assertTrue(procReadCompiled.warnings.any { "resolved to /proc/" in it && it.endsWith("/maps)") })

        val procExeLink = tempDir.resolve("proc-exe-link")
        Files.createSymbolicLink(procExeLink, Path.of("/proc/self/environ"))
        val procExecBob = BillOfBehavior(execs = setOf(procExeLink.toString()))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(procExecBob, completeCov.withTestBound(procExecBob), base)
        }
    }

    @Test
    fun `handles dangling symlinks expands forbidden ceiling emits promotion warnings and gates bind by family`() {
        val fakeBin = createDummyElf(tempDir.resolve("bin/app3"))
        val fakeHome = Files.createDirectories(tempDir.resolve("home-user"))
        val danglingBaseRw = tempDir.resolve("dangling-rw")
        Files.createSymbolicLink(danglingBaseRw, tempDir.resolve("does-not-exist-rw"))
        val base =
            MazewallProcess
                .builder(fakeBin)
                .workingDir(tempDir)
                .allowReadWrite(danglingBaseRw)
                .buildSpec()
        val completeEnv = ProfileEnvironment("6.12.0", EbpfLoad.Denied("test"), ioUringDisabled = true)
        val completeCov = ProfilingCoverage.inferSubprocess("test", emptyList(), 0, true, completeEnv)

        // Dangling symlink in reads/writes/parent-dir must never throw NoSuchFileException.
        val workDir = Files.createDirectories(tempDir.resolve("work"))
        val danglingRead = workDir.resolve("dangling-read")
        Files.createSymbolicLink(danglingRead, workDir.resolve("missing-read-target"))
        val danglingWrite = workDir.resolve("dangling-write")
        Files.createSymbolicLink(danglingWrite, workDir.resolve("missing-write-target"))
        val danglingDir = workDir.resolve("dangling-dir")
        Files.createSymbolicLink(danglingDir, workDir.resolve("missing-dir-target"))
        val danglingBob =
            BillOfBehavior(
                opens = setOf(danglingRead.toString()),
                fsWritePaths = setOf(danglingWrite.toString(), danglingDir.resolve("child.txt").toString()),
            )
        val danglingCompiled = SubprocessSpecCompiler.compile(danglingBob, completeCov.withTestBound(danglingBob), base, userHomeOverride = fakeHome)
        assertTrue(workDir.toRealPath() in danglingCompiled.spec.readWritePaths)
        assertTrue(danglingCompiled.warnings.any { "dangling symlink" in it && "ENOENT" in it })
        assertTrue(danglingCompiled.warnings.any { "promoted write" in it && "dangling symlink" in it })

        // Expanded forbidden promotion ceiling.
        val homeReal = fakeHome.toRealPath()
        val forbiddenPaths =
            listOf(
                Path.of("/"),
                Path.of("/tmp"),
                homeReal,
                homeReal.resolve(".ssh"),
                homeReal.resolve(".ssh/controlmasters"),
                homeReal.resolve(".aws"),
                Path.of("/run/user"),
                Path.of("/run/user/1000"),
                Path.of("/usr/bin"),
                Path.of("/usr/sbin"),
                Path.of("/usr/lib"),
                Path.of("/usr/lib/x86_64-linux-gnu"),
                Path.of("/usr/lib64"),
                Path.of("/var/lib"),
                Path.of("/var/log"),
                Path.of("/var/spool"),
            )
        for (forbidden in forbiddenPaths) {
            assertTrue(
                SubprocessSpecCompiler.isForbiddenPromotionTarget(forbidden, emptySet(), homeReal),
                "Expected forbidden promotion target: $forbidden",
            )
        }
        assertFalse(SubprocessSpecCompiler.isForbiddenPromotionTarget(homeReal.resolve(".ssh"), setOf(homeReal.resolve(".ssh")), homeReal))
        assertFalse(SubprocessSpecCompiler.isForbiddenPromotionTarget(homeReal.resolve("work/app"), emptySet(), homeReal))

        // Dangling symlink inside ~/.ssh must fail closed.
        val dotSsh = Files.createDirectories(fakeHome.resolve(".ssh"))
        val sshWriteBob = BillOfBehavior(fsWritePaths = setOf(dotSsh.resolve("missing.key").toString()))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(sshWriteBob, completeCov.withTestBound(sshWriteBob), base, userHomeOverride = fakeHome)
        }

        // Dangling symlink targeting /proc must fail closed.
        val danglingProc = workDir.resolve("dangling-proc-link")
        Files.createSymbolicLink(danglingProc, Path.of("/proc/nonexistent-mazewall-entry"))
        val danglingProcBob = BillOfBehavior(fsWritePaths = setOf(danglingProc.toString()))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(danglingProcBob, completeCov.withTestBound(danglingProcBob), base, userHomeOverride = fakeHome)
        }

        // bind(AF_NETLINK) (glibc getaddrinfo) compiles cleanly to AllowTcpConnect with warning, both online and offline.
        val corr = ObservationCorrelation(1, Tid(1))
        val netlinkObs =
            listOf(
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, "BIND")
                    .withBindKind(ObservedBindKind.NETLINK),
                ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, NetworkEndpoint("127.0.0.1", 443)),
            )
        val netlinkBob = BobCompiler.compileObservations(netlinkObs, allowIncompleteOpenFlags = true)
        val netlinkCov = ProfilingCoverage.inferSubprocess("test", netlinkObs, 0, true, completeEnv).withTestBound(netlinkBob)
        val netlinkResult = ProfilingResult(Unit, netlinkBob, emptyMap(), netlinkCov, netlinkObs)
        val netlinkOnline = netlinkResult.toProcessSandboxSpec(base)
        val netlinkOffline = ProfileDocument.fromJson(netlinkResult.toProfileDocumentJson()).toProcessSandboxSpec(base)
        assertEquals(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)), netlinkOnline.spec.networkPolicy)
        assertEquals(netlinkOnline.spec, netlinkOffline.spec)
        assertTrue(netlinkOnline.warnings.any { "AF_NETLINK" in it })

        // bind(AF_UNIX) also permits AllowTcpConnect.
        val unixObs =
            listOf(
                io.mazewall.profiler.api.ProfileObservation
                    .Syscall(corr, io.mazewall.profiler.api.ObservationSource.USER_NOTIF, "BIND")
                    .withBindKind(ObservedBindKind.UNIX),
            )
        val unixBob = BobCompiler.compileObservations(unixObs, allowIncompleteOpenFlags = true)
        assertEquals(
            ProcessNetworkPolicy.DenyAll,
            SubprocessSpecCompiler.compile(unixBob, completeCov.withTestBound(unixBob), base).spec.networkPolicy,
        )

        // bind(AF_INET) and unverified bind() fail closed unless fallback enabled.
        val inetObs =
            listOf(
                io.mazewall.profiler.api.ProfileObservation
                    .Syscall(corr, io.mazewall.profiler.api.ObservationSource.USER_NOTIF, "BIND")
                    .withBindKind(ObservedBindKind.INET_TCP),
            )
        val inetBob = BobCompiler.compileObservations(inetObs, allowIncompleteOpenFlags = true)
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(inetBob, completeCov.withTestBound(inetBob), base)
        }
        val bareBindBob = BillOfBehavior(syscalls = setOf(io.mazewall.platform.syscall.Syscall.BIND))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(bareBindBob, completeCov.withTestBound(bareBindBob), base)
        }
    }

    @Test
    fun `untyped BIND cannot be masked by sibling NETLINK bind across BobCompiler BillOfBehavior plus and stackProfile`() {
        val fakeBin = createDummyElf(tempDir.resolve("bin/app-bind-mask"))
        val base = MazewallProcess.builder(fakeBin).workingDir(tempDir).buildSpec()
        val completeEnv = ProfileEnvironment("6.12.0", EbpfLoad.Denied("test"), ioUringDisabled = true)
        val completeCov = ProfilingCoverage.inferSubprocess("test", emptyList(), 0, true, completeEnv)
        val corr = ObservationCorrelation(1, Tid(1))

        // 1. BobCompiler: BIND(NETLINK) + untyped BIND (bindKind == null) must record UNRESOLVED and fail closed.
        val mixedObs =
            listOf(
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, "BIND")
                    .withBindKind(ObservedBindKind.NETLINK),
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, "BIND"),
            )
        val mixedBob = BobCompiler.compileObservations(mixedObs, allowIncompleteOpenFlags = true)
        assertTrue(ObservedBindKind.UNRESOLVED in mixedBob.sbobEvidence.bindKinds)
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(mixedBob, completeCov.withTestBound(mixedBob), base)
        }

        // 2. BillOfBehavior.plus: merging BIND(NETLINK) with legacy untyped BIND must fail closed in both orders.
        val netlinkOnlyBob =
            BobCompiler.compileObservations(
                listOf(
                    ProfileObservation
                        .Syscall(corr, ObservationSource.USER_NOTIF, "BIND")
                        .withBindKind(ObservedBindKind.NETLINK),
                ),
                allowIncompleteOpenFlags = true,
            )
        val untypedBindBob = BillOfBehavior(syscalls = setOf(Syscall.BIND))
        for (merged in listOf(netlinkOnlyBob + untypedBindBob, untypedBindBob + netlinkOnlyBob)) {
            assertTrue(ObservedBindKind.UNRESOLVED in merged.sbobEvidence.bindKinds)
            assertThrows(IllegalStateException::class.java) {
                SubprocessSpecCompiler.compile(merged, completeCov.withTestBound(merged), base)
            }
        }

        // 3. stackProfile: untyped BIND (ConnectResolution.NotApplicable) alongside NETLINK must fail closed.
        val stackUntypedBob =
            BillOfBehavior.withEvidence(
                syscalls = setOf(Syscall.BIND),
                stackProfile = mapOf(TraceEvent.Generic(Tid(1), "BIND", emptyList()) to emptyList()),
                sbobEvidence = SbobObservationEvidence(bindKinds = setOf(ObservedBindKind.NETLINK)),
            )
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(stackUntypedBob, completeCov.withTestBound(stackUntypedBob), base)
        }

        // 4. Relative dangling symlink targeting /proc through a symlinked parent directory must fail closed
        //    (symlinked parent is deeper than its real target, so logical parent resolution would miss /proc).
        val shallowDir = Files.createDirectories(tempDir.resolve("shallow"))
        val deepParentHolder = Files.createDirectories(tempDir.resolve("d1/d2/d3"))
        val deepParentLink = deepParentHolder.resolve("to-shallow")
        Files.createSymbolicLink(deepParentLink, shallowDir)
        val shallowDepth = shallowDir.toRealPath().nameCount
        val relativeToProc = Path.of("../".repeat(shallowDepth) + "proc/nonexistent-mazewall-entry")
        val danglingRelativeProc = shallowDir.resolve("rel-proc-link")
        Files.createSymbolicLink(danglingRelativeProc, relativeToProc)
        val relProcBob = BillOfBehavior(fsWritePaths = setOf(deepParentLink.resolve("rel-proc-link").toString()))
        assertThrows(IllegalStateException::class.java) {
            SubprocessSpecCompiler.compile(relProcBob, completeCov.withTestBound(relProcBob), base)
        }
    }

    private fun ProfilingCoverage.withTestBound(bob: BillOfBehavior): ProfilingCoverage =
        ProfilingCoverage(
            strategy = strategy,
            strategyReason = strategyReason,
            processWide = processWide,
            ioUring = ioUring,
            pathResolution = pathResolution,
            stacks = stacks,
            droppedEvents = droppedEvents,
            drainComplete = drainComplete,
            environment = environment,
            integrity =
                ProfileIntegrity(
                    true,
                    warnings,
                    bob.evidenceDigest(),
                ),
        )

    private fun createDummyElf(path: Path): Path {
        Files.createDirectories(path.parent)
        val buf =
            java.nio.ByteBuffer
                .allocate(128)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN)
        buf.put(0x7F.toByte())
        buf.put('E'.code.toByte())
        buf.put('L'.code.toByte())
        buf.put('F'.code.toByte())
        buf.put(4, 2.toByte()) // ELFCLASS64
        buf.put(5, 1.toByte()) // ELFDATA2LSB
        buf.putLong(32, 64L) // e_phoff
        buf.putShort(54, 56.toShort()) // e_phentsize
        buf.putShort(56, 1.toShort()) // e_phnum
        buf.putInt(64, 1) // PT_LOAD (static)
        Files.write(path, buf.array())
        return path
    }
}
