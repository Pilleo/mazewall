@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer

import io.mazewall.enforcer.api.ArgSlot
import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.SealedCommandTemplate
import io.mazewall.enforcer.api.SealedProcessSpawner
import io.mazewall.enforcer.subprocess.ImmutablePathVerifier
import io.mazewall.enforcer.subprocess.SealedHelperLaunchRequest
import io.mazewall.enforcer.subprocess.SealedHelperProcessPreparation
import io.mazewall.enforcer.subprocess.SealedSpawnerClasspath
import io.mazewall.enforcer.subprocess.SealedSpawnerProtocol
import io.mazewall.enforcer.subprocess.SealedSpawnerRequest
import io.mazewall.enforcer.subprocess.SealedSpawnerResponse
import io.mazewall.enforcer.subprocess.SpawnerErrorCode
import io.mazewall.enforcer.subprocess.SpawnerSecurityPolicy
import io.mazewall.enforcer.subprocess.SubprocessLauncher
import io.mazewall.enforcer.subprocess.WireCatalogEntry
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class SealedProcessSpawnerFreshJvmTest : BaseIntegrationTest() {
    @Test
    fun `spawner coexists with ProcessLockdown MAZEWALL_STRICT across platform and virtual threads`() {
        IsolatedProcessTester.runIsolatedTest(CoexistenceMain::class.java.name)
    }

    @Test
    fun `zero-exec default leaves spawnerChannelOpen false and refuses late spawner open`() {
        IsolatedProcessTester.runIsolatedTest(ZeroExecDefaultMain::class.java.name)
    }

    @Test
    fun `helper enforces ScopedPath traversal denial, Seccomp NNP status, and fatal duplicate seal`() {
        IsolatedProcessTester.runIsolatedTest(HardeningMain::class.java.name)
    }

    @Test
    fun `spawner enforces maxConcurrentChildren, maxDuration timeout, SIGNAL destroyForcibly, SocketPair proxy, and clean close`() {
        IsolatedProcessTester.runIsolatedTest(LifecycleAndQuotasMain::class.java.name)
    }

    private companion object {
        fun testSecurityPolicy(): SpawnerSecurityPolicy {
            val isRoot = Files.getAttribute(Path.of("/proc/self"), "unix:uid").let { (it as Number).toLong() == 0L }
            val hostIdentity = ImmutablePathVerifier.readHostIdentity()
            val hasPtrace = ImmutablePathVerifier.hasPtraceCapability(hostIdentity)
            val hasDacOverride = ImmutablePathVerifier.hasDacOverrideCapability(hostIdentity)
            return SpawnerSecurityPolicy(
                verifyImmutablePaths = !isRoot && !hasDacOverride,
                verifyHelperClasspathImmutable = false,
                allowDirectoryClasspath = true,
                verifyNoDangerousCapabilities = !isRoot && !hasPtrace && !hasDacOverride,
            )
        }
    }

    object CoexistenceMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val echoBin = Path.of("/bin/echo").toRealPath()
            val trueBin = Path.of("/bin/true").toRealPath()
            val spawner =
                SealedProcessSpawner
                    .builder()
                    .register(
                        "echo",
                        SealedCommandTemplate
                            .builder(echoBin)
                            .arg(ArgSlot.Token("msg", "^[A-Za-z0-9_-]+$", 64))
                            .denyChildProcessFork(true)
                            .build(),
                    ).openWithPolicy(testSecurityPolicy())

            try {
                val installation = ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL_STRICT, RuntimeProfile.HOTSPOT_JIT)
                assertTrue(installation.spawnerChannelOpen, "Expected spawnerChannelOpen=true after pre-lockdown open")

                assertThrows<ContainmentChildLaunch.Refused> {
                    MazewallProcess.builder(trueBin).start()
                }

                // Platform thread spawn
                val p1 = spawner.spawn("echo", mapOf("msg" to "platform-ok"))
                val out1 = p1.inputStream
                    .readAllBytes()
                    .toString(StandardCharsets.UTF_8)
                    .trim()
                assertEquals(0, p1.runAndWait(Duration.ofSeconds(10)))
                assertEquals("platform-ok", out1)

                // Virtual thread spawn
                val vtOut = AtomicReference<String>()
                val vtCode = AtomicReference<Int>()
                val vtFailure = AtomicReference<Throwable>()
                val vt =
                    Thread.startVirtualThread {
                        try {
                            val p2 = spawner.spawn("echo", mapOf("msg" to "virtual-ok"))
                            vtOut.set(
                                p2.inputStream
                                .readAllBytes()
                                .toString(StandardCharsets.UTF_8)
                                .trim(),
                            )
                            vtCode.set(p2.runAndWait(Duration.ofSeconds(10)))
                        } catch (t: Throwable) {
                            vtFailure.set(t)
                        }
                    }
                vt.join(15_000L)
                vtFailure.get()?.let { throw AssertionError("Virtual thread spawn failed", it) }
                assertEquals(0, vtCode.get())
                assertEquals("virtual-ok", vtOut.get())
            } finally {
                spawner.close()
                assertFalse(spawner.isOpen)
            }
        }
    }

    object ZeroExecDefaultMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val trueBin = Path.of("/bin/true").toRealPath()
            val installation = ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL_STRICT, RuntimeProfile.HOTSPOT_JIT)
            assertFalse(installation.spawnerChannelOpen, "Expected spawnerChannelOpen=false in default hard lock")

            val template = SealedCommandTemplate.builder(trueBin).build()
            assertThrows<ContainmentChildLaunch.Refused> {
                SealedProcessSpawner.builder().register("true", template).openWithPolicy(testSecurityPolicy())
            }
        }
    }

    object HardeningMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val tempRoot = Files.createTempDirectory("mazewall-spawner-hardening-")
            try {
                val allowedDir = Files.createDirectory(tempRoot.resolve("allowed")).toRealPath()
                val secretFile = Files.writeString(tempRoot.resolve("secret.txt"), "top-secret")
                Files.writeString(allowedDir.resolve("ok.txt"), "allowed-data")
                Files.createSymbolicLink(allowedDir.resolve("escape-link"), secretFile)

                val catBin = Path.of("/bin/cat").toRealPath()
                val template =
                    SealedCommandTemplate
                        .builder(catBin)
                        .workingDir(allowedDir)
                        .allowReadOnly(allowedDir)
                        .arg(ArgSlot.ScopedPath("file", allowedDir, writable = false))
                        .build()

                val hostIdentity = ImmutablePathVerifier.readHostIdentity()
                if (ImmutablePathVerifier.hasPtraceCapability(hostIdentity) ||
                    ImmutablePathVerifier.hasDacOverrideCapability(hostIdentity)
                ) {
                    assertThrows<SecurityException> {
                        SealedProcessSpawner
                            .builder()
                            .register("cat", template)
                            .openWithPolicy(
                                SpawnerSecurityPolicy(
                                    verifyImmutablePaths = false,
                                    verifyHelperClasspathImmutable = false,
                                    allowDirectoryClasspath = true,
                                    verifyNoDangerousCapabilities = true,
                                ),
                            )
                    }
                }

                val spawner = SealedProcessSpawner.builder().register("cat", template).openWithPolicy(testSecurityPolicy())
                try {
                    val okProc = spawner.spawn("cat", mapOf("file" to "ok.txt"))
                    val out = okProc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                    assertEquals(0, okProc.runAndWait(Duration.ofSeconds(10)))
                    assertEquals("allowed-data", out)

                    // Symlink & .. escape rejected inside helper openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)
                    assertThrows<IllegalArgumentException> {
                        spawner.spawn("cat", mapOf("file" to "escape-link"))
                    }
                    assertThrows<IllegalArgumentException> {
                        spawner.spawn("cat", mapOf("file" to "../secret.txt"))
                    }
                    assertTrue(spawner.isOpen)
                } finally {
                    spawner.close()
                }

                verifyDirectHelperAntiAttachAndDoubleSeal(catBin, allowedDir)
            } finally {
                tempRoot.toFile().deleteRecursively()
            }
        }

        private fun verifyDirectHelperAntiAttachAndDoubleSeal(
            catBin: Path,
            allowedDir: Path,
        ) {
            val engine = LinuxNative.snapshot()
            val javaHome = Path.of(System.getProperty("java.home")).toRealPath()
            val javaExec = javaHome.resolve("bin").resolve("java").toRealPath()
            val classpath = SealedSpawnerClasspath.resolve(emptyList(), allowDirectoryEntries = true)
            val tmpl = SealedCommandTemplate
                .builder(catBin)
                .workingDir(allowedDir)
                .allowReadOnly(allowedDir)
                .build()
            val ceilingSpec = tmpl.toHelperCeilingSpec()
            val dummyJava =
                SealedCommandTemplate.builder(javaExec).build().toHelperCeilingSpec()
            val linkages = LinkedHashMap(SubprocessLauncher.parseExecutableLinkages(dummyJava))
            linkages.putAll(SubprocessLauncher.parseExecutableLinkages(ceilingSpec))

            val started =
                SealedHelperProcessPreparation.startSealedHelper(
                    request = SealedHelperLaunchRequest(javaExec, javaHome, classpath, listOf(ceilingSpec), linkages),
                    engine = engine,
                )
            try {
                val hostPid = ProcessHandle.current().pid().toInt()
                val hostPgid = engine.process
                    .getpgid(0)
                    .getOrThrow("getpgid")
                    .toInt()
                val entry = WireCatalogEntry.fromTemplate("cat", tmpl, ImmutablePathVerifier.captureFileIdentity(catBin), emptyMap())
                val sealBytes =
                    SealedSpawnerProtocol.encodeRequest(
                        SealedSpawnerRequest.SealCatalog(hostPid, hostPgid, 4, null, listOf(entry)),
                    )
                SeqpacketSocket.writePacket(engine, started.controlSocket, sealBytes)
                val readyMsg = SeqpacketSocket.recvPacket(engine, started.controlSocket, SealedSpawnerProtocol.MAX_PACKET_BYTES, 0, true)
                val ready = SealedSpawnerProtocol.decodeResponse(requireNotNull(readyMsg).payload) as SealedSpawnerResponse.Ready
                assertTrue(ready.landlockAbi >= 1)

                // Verify helper kernel containment in /proc/<helperPid>/status (NoNewPrivs=1, Seccomp=2)
                val statusLines = Files.readAllLines(Path.of("/proc/${ready.helperPid}/status"))
                assertTrue(statusLines.any { it.startsWith("NoNewPrivs:") && it.trim().endsWith("1") }, "Expected NoNewPrivs=1 in helper: $statusLines")
                assertTrue(statusLines.any { it.startsWith("Seccomp:") && it.trim().endsWith("2") }, "Expected Seccomp=2 in helper: $statusLines")

                val uid = (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toLong()
                val hostIdentity = ImmutablePathVerifier.readHostIdentity()
                if (uid != 0L && !ImmutablePathVerifier.hasPtraceCapability(hostIdentity)) {
                    assertThrows<AccessDeniedException> {
                        Files.newByteChannel(Path.of("/proc/${ready.helperPid}/mem")).close()
                    }
                }

                // Second SEAL_CATALOG must fail closed and terminate helper
                SeqpacketSocket.writePacket(engine, started.controlSocket, sealBytes)
                val dupReply = SeqpacketSocket.recvPacket(engine, started.controlSocket, SealedSpawnerProtocol.MAX_PACKET_BYTES, 0, true)
                val err = SealedSpawnerProtocol.decodeResponse(requireNotNull(dupReply).payload) as SealedSpawnerResponse.Error
                assertEquals(SpawnerErrorCode.INVALID_STATE, err.code)
                assertTrue(started.reaper.waitFor(5, TimeUnit.SECONDS), "Helper should self-terminate after duplicate SEAL_CATALOG")
            } finally {
                started.controlSocket.let { if (it.isLiveForIo()) it.run { SubprocessLauncher.closeDescriptorsQuietly(engine, listOf(it)) } }
                started.stderrDrain.retire()
                started.reaper.destroyForcibly()
            }
        }
    }

    object LifecycleAndQuotasMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val sleepBin = Path.of("/bin/sleep").toRealPath()
            val trueBin = Path.of("/bin/true").toRealPath()
            val spawner =
                SealedProcessSpawner
                    .builder()
                    .maxConcurrentChildren(1)
                    .register(
                        "sleep-long",
                        SealedCommandTemplate
                        .builder(sleepBin)
                        .arg("5")
                        .maxDuration(Duration.ofSeconds(10))
                        .build(),
                    ).register(
                        "sleep-timeout",
                        SealedCommandTemplate
                        .builder(sleepBin)
                        .arg("5")
                        .maxDuration(Duration.ofMillis(200))
                        .build(),
                    ).register(
                        "proxy-true",
                        SealedCommandTemplate
                            .builder(trueBin)
                            .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
                            .build(),
                    ).openWithPolicy(testSecurityPolicy())

            try {
                // maxConcurrentChildren = 1 enforced + release after SIGNAL destroyForcibly
                val first = spawner.spawn("sleep-long")
                assertThrows<IllegalStateException> { spawner.spawn("sleep-long") }
                first.destroyForcibly()
                assertTrue(first.waitFor(5, TimeUnit.SECONDS))
                assertTrue(first.exitValue() >= 128)

                // Slot freed -> short maxDuration kill works independently
                val timedOut = spawner.spawn("sleep-timeout")
                assertTrue(timedOut.waitFor(5, TimeUnit.SECONDS))
                assertEquals(137, timedOut.exitValue())

                // PreConnectedProxy.SocketPair yields non-null proxyChannel and clean exit 0
                val proxied = spawner.spawn("proxy-true")
                val channel = requireNotNull(proxied.proxyChannel) { "Expected proxyChannel for SocketPair" }
                assertEquals(0, proxied.runAndWait(Duration.ofSeconds(5)))
                channel.shutdownOutput()
                channel.close()

                // spawner.close() while child alive reaps cleanly
                val lingering = spawner.spawn("sleep-long")
                assertTrue(lingering.isAlive)
                spawner.close()
                assertFalse(spawner.isOpen)
                assertThrows<IllegalStateException> { spawner.spawn("sleep-long") }
                assertTrue(lingering.waitFor(5, TimeUnit.SECONDS))
            } finally {
                spawner.close()
            }
        }
    }
}
