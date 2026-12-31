@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

@EnabledIfLinuxAndSupported
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class MazewallProcessSecurityIntegrationTest : BaseIntegrationTest() {
    private lateinit var probeBinary: Path
    private lateinit var probeDir: Path

    @BeforeAll
    fun compileProbe() {
        probeDir = Files.createTempDirectory("mazewall-security-probe")
        probeBinary = probeDir.resolve("probe")
        val sourceFile = probeDir.resolve("subprocess_security_probe.c")
        val resourceStream =
            requireNotNull(this::class.java.getResourceAsStream("/subprocess_security_probe.c")) {
                "Missing /subprocess_security_probe.c test resource"
            }
        resourceStream.use { input ->
            Files.copy(input, sourceFile)
        }
        val compiler = listOf("clang", "gcc", "cc").first { commandExists(it) }
        val compile =
            ProcessBuilder(compiler, "-O1", "-pthread", sourceFile.toString(), "-o", probeBinary.toString())
                .redirectErrorStream(true)
                .start()
        val output = compile.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertEquals(0, compile.waitFor(), "Failed to compile probe with $compiler: $output")
    }

    @AfterAll
    fun cleanupProbe() {
        if (::probeDir.isInitialized) {
            probeDir.toFile().deleteRecursively()
        }
    }

    private fun commandExists(cmd: String): Boolean {
        val check = ProcessBuilder("/usr/bin/env", "which", cmd).redirectErrorStream(true).start()
        return check.waitFor() == 0
    }

    @Test
    fun `T-04 enforces PT_INTERP single-binary pinning, shebang rejection, char devices, and workingDir isolation`(
        @TempDir tempDir: Path,
    ) {
        val script = tempDir.resolve("shebang.sh")
        Files.writeString(script, "#!/bin/sh\necho nope\n")
        assertThrows<IllegalArgumentException> {
            MazewallProcess.builder(script).workingDir(tempDir).start()
        }

        val unlistedExec = Files.copy(Path.of("/bin/true"), tempDir.resolve("unlisted-true"))
        unlistedExec.toFile().setExecutable(true)

        val output =
            MazewallProcess
                .builder(probeBinary, "t04", unlistedExec.toString())
                .workingDir(tempDir)
                .start()
                .use { proc ->
                    val out = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                    assertEquals(0, proc.waitFor(), "Unexpected T-04 failure: $out")
                    out
                }

        val results = parseKeyValues(output)
        assertEquals(0, results["devnull"])
        assertEquals(NativeConstants.EACCES, results["exec_sh"])
        assertEquals(NativeConstants.EACCES, results["exec_unlisted"])
        assertEquals(NativeConstants.EACCES, results["cwd_opendir"])
    }

    @Test
    fun `T-05 blocks fileless memfd and clone3 or clone namespace escapes while allowing child pthreads`() {
        val output = MazewallProcess.builder(probeBinary, "t05").start().use { proc ->
            val out = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
            assertEquals(0, proc.waitFor(), "Unexpected T-05 failure: $out")
            out
        }

        val results = parseKeyValues(output)
        assertEquals(NativeConstants.EPERM, results["memfd_create"])
        assertEquals(NativeConstants.EPERM, results["execveat_empty"])
        assertTrue(
            results["clone3"] in setOf(NativeConstants.ENOSYS, NativeConstants.EPERM),
            "Expected ENOSYS or EPERM on clone3, got ${results["clone3"]}",
        )
        assertEquals(NativeConstants.EPERM, results["clone_newuser"])
        assertEquals(NativeConstants.EPERM, results["unshare"])
        assertEquals(1, results["pthread_ok"])
    }

    @Test
    fun `T-06 blocks same-UID parent kill, 64-bit PID, PGID re-entry, prlimit64, sched_setaffinity, SHM, and ptrace`() {
        val ppid = ProcessHandle.current().pid().toInt()
        val parentPgid = LinuxNative.process
            .getpgid(0)
            .getOrThrow("getpgid(0)")
            .toInt()
        val siblingTid = LinuxNative.process.gettid().value

        val output =
            MazewallProcess
                .builder(probeBinary, "t06", ppid.toString(), parentPgid.toString(), siblingTid.toString())
                .start()
                .use { proc ->
                    val out = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                    assertEquals(0, proc.waitFor(), "Unexpected T-06 failure: $out")
                    out
                }

        val results = parseKeyValues(output)
        val eperm = NativeConstants.EPERM
        val eacces = NativeConstants.EACCES
        assertEquals(eperm, results["kill_ppid"])
        assertEquals(eperm, results["kill_ppid64"])
        assertEquals(eperm, results["kill_pgid"])
        assertEquals(eperm, results["setsid"])
        assertEquals(eperm, results["setpgid_parent"])
        assertEquals(eperm, results["pidfd_open"])
        assertEquals(eperm, results["tgkill"])
        assertEquals(eperm, results["prlimit64"])
        assertEquals(eperm, results["sched_setaffinity"])
        assertEquals(eperm, results["shmget"])
        assertEquals(eperm, results["ptrace"])
        assertEquals(eacces, results["proc_ppid_environ"])
        assertEquals(eperm, results["fcntl_setown"])
        assertEquals(eperm, results["fcntl_setown_ex"])
        assertEquals(eperm, results["fcntl_setsig"])
        assertEquals(eperm, results["fcntl_setfl_async"])
        assertEquals(eperm, results["ioctl_fiosetown"])
        assertEquals(eperm, results["ioctl_siocspgrp"])
        assertEquals(eperm, results["ioctl_fioasync"])
        assertEquals(1, results["fcntl_getfl_ok"])
        assertEquals(1, results["fcntl_setfl_nonblock_ok"])
    }

    @Test
    fun `T-07 enforces socket family, type, protocol, BIND_TCP, and Unrestricted AF_NETLINK rules`() {
        val abi = Platform.featureMatrix.landlockAbiVersion
        if (abi >= 4) {
            val out =
                MazewallProcess
                    .builder(probeBinary, "t07-allow")
                    .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)))
                    .start()
                    .use { allowProc ->
                        val text = allowProc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                        assertEquals(0, allowProc.waitFor(), "Unexpected T-07 allow failure: $text")
                        text
                    }
            val r = parseKeyValues(out)
            assertEquals(NativeConstants.EPERM, r["udp"])
            assertEquals(NativeConstants.EPERM, r["raw_inet"])
            assertEquals(NativeConstants.EPERM, r["sctp"])
            assertEquals(NativeConstants.EPERM, r["netlink"])
            assertEquals(0, r["tcp_sock"])
            assertEquals(NativeConstants.EPERM, r["tcp_bind"])
            assertEquals(NativeConstants.EACCES, r["tcp_connect_80"])
        } else {
            assertThrows<UnsupportedKernelFeatureException> {
                MazewallProcess
                    .builder(probeBinary, "t07-allow")
                    .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)))
                    .degradedPolicy(ProcessDegradedPolicy.STRICT)
                    .start()
            }
        }

        val unrestrictedOut =
            MazewallProcess
                .builder(probeBinary, "t07-unrestricted")
                .networkPolicy(ProcessNetworkPolicy.Unrestricted)
                .start()
                .use { unrestrictedProc ->
                    val text = unrestrictedProc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                    assertEquals(0, unrestrictedProc.waitFor(), "Unexpected T-07 unrestricted failure: $text")
                    text
                }
        val u = parseKeyValues(unrestrictedOut)
        assertEquals(0, u["netlink"])
        assertEquals(NativeConstants.EPERM, u["packet"])
        assertEquals(NativeConstants.EPERM, u["vsock"])
        assertEquals(NativeConstants.EPERM, u["raw_inet"])
    }

    private fun parseKeyValues(text: String): Map<String, Int> =
        text
            .lineSequence()
            .filter { '=' in it }
            .associate { line ->
                val idx = line.indexOf('=')
                line.substring(0, idx) to line.substring(idx + 1).toInt()
            }
}
