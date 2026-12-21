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

        val symlinkLeaf = tempDir.resolve("link-leaf")
        val targetElsewhere = Path.of("/tmp")
        Files.createSymbolicLink(symlinkLeaf, targetElsewhere)
        val symBob = BillOfBehavior(fsWritePaths = setOf(symlinkLeaf.toString()))
        val symCompiled = SubprocessSpecCompiler.compile(symBob, completeCov.withTestBound(symBob), base)
        assertEquals(setOf(tempDir.toRealPath()), symCompiled.spec.readWritePaths)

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
