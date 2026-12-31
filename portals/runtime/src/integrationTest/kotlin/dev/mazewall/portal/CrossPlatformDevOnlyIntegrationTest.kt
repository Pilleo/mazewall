@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.portal.internal.CrossPlatformDevEndpoint
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.spi.PortalWorkerArgs
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.devcontainment.DevContainmentService
import test.devcontainment.DevReadFdService
import java.io.File
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.channels.ServerSocketChannel
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
internal class CrossPlatformDevOnlyIntegrationTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `CrossPlatformDevOnly runs Portals isolate end to end cleans up 0700 socket dir and handles worker errors`(
        @TempDir tempDir: Path,
    ) {
        // Verify CrossPlatformDevEndpoint creates an owner-only 0700 directory and cleans it up.
        val probeEndpoint = CrossPlatformDevEndpoint.create()
        val probeDir = probeEndpoint.dir
        try {
            assertTrue(Files.isDirectory(probeDir))
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                assertEquals(
                    PosixFilePermissions.fromString("rwx------"),
                    Files.getPosixFilePermissions(probeDir),
                )
            }
        } finally {
            probeEndpoint.retire()
        }
        assertFalse(Files.exists(probeDir), "dev socket directory was not cleaned up on retire()")

        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "dev-contract.jar", devContractSources(), emptyList())
        val implJar = compileJar(tempDir, "dev-impl.jar", devImplSources(), listOf(contractJar))
        val tmpRoot = Path.of(System.getProperty("java.io.tmpdir"))
        val beforeDirs = listDevSocketDirs(tmpRoot)

        val portal =
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        val workerPid: Long
        portal.use { isolated ->
            val health = isolated.warmUp()
            workerPid = health.workerPids.single()
            assertTrue(ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false))

            assertEquals("dev:hello:ada", isolated.service.greet("ada"))

            val remote = assertThrows(PortalRemoteCallException::class.java) { isolated.service.fail("boom") }
            assertTrue(remote.remoteMessage.contains("boom"))

            assertEquals("dev:hello:recovered", isolated.service.greet("recovered"))
        }

        assertFalse(ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false))
        val leakedDirs = listDevSocketDirs(tmpRoot) - beforeDirs
        assertTrue(leakedDirs.isEmpty(), "Leaked CrossPlatformDevOnly socket directories: $leakedDirs")
    }

    @Test
    fun `CrossPlatformDevOnly runs RawPortal end to end`(
        @TempDir tempDir: Path,
    ) {
        val runtimeCp = workerRuntimeClasspath()
        val handlerJar = compileJar(tempDir, "dev-raw-handler.jar", rawHandlerSources(), runtimeCp)
        RawPortal
            .builder(RAW_HANDLER_CLASS_NAME, runtimeCp, listOf(handlerJar))
            .containmentPolicy(PortalContainmentPolicy.CrossPlatformDevOnly)
            .limits(PortalRuntimeLimits(workers = 1))
            .open()
            .use { raw ->
                assertEquals(
                    "raw:ping:hello",
                    raw.invoke("ping", "hello".toByteArray(Charsets.UTF_8)).decodeToString(),
                )
                val remote =
                    assertThrows(PortalRemoteCallException::class.java) {
                        raw.invoke("fail", "raw-boom".toByteArray(Charsets.UTF_8))
                    }
                assertTrue(remote.remoteMessage.contains("raw-boom"))
                assertEquals(
                    "raw:ping:healthy",
                    raw.invoke("ping", "healthy".toByteArray(Charsets.UTF_8)).decodeToString(),
                )
            }
    }

    @Test
    fun `CrossPlatformDevOnly enforces Selector deadline timeout and recovers on replacement worker`(
        @TempDir tempDir: Path,
    ) {
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "dev-timeout-contract.jar", devContractSources(), emptyList())
        val implJar = compileJar(tempDir, "dev-timeout-impl.jar", devImplSources(), listOf(contractJar))

        Portals
            .isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1, callTimeout = Duration.ofMillis(2_000L)),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            ).use { isolated ->
                val initialPid = isolated.warmUp().workerPids.single()
                val startNanos = System.nanoTime()
                val timeoutFailure =
                    assertThrows(PortalCallException::class.java) {
                        isolated.service.sleepMillis(8_000L)
                    }
                val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, timeoutFailure.evidence)
                assertTrue(
                    timeoutFailure.cause is PortalReadTimeoutException,
                    "Expected PortalReadTimeoutException cause, got: ${timeoutFailure.cause}",
                )
                assertTrue(elapsedMs < 5_000L, "Expected timely Selector deadline timeout, took ${elapsedMs}ms")

                assertEquals("dev:hello:fresh", isolated.service.greet("fresh"))
                val replacementPid = isolated.health().workerPids.single()
                assertNotEquals(initialPid, replacementPid, "Expected worker replacement after deadline timeout")
            }
    }

    @Test
    fun `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT fails closed on both host broker and worker subprocess`(
        @TempDir tempDir: Path,
    ) {
        val envBlocked =
            assertThrows(PortalIsolationException::class.java) {
                PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly) { key ->
                    if (key == PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV) "true" else null
                }
            }
        assertTrue(envBlocked.message.orEmpty().contains(PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV))

        val runtimeCp = workerRuntimeClasspath()
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()

        // 1. Worker subprocess launched with --dev-uncontained-socket under kill switch must refuse and exit non-zero.
        val devSocket = tempDir.resolve("killswitch.sock")
        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
            server.bind(UnixDomainSocketAddress.of(devSocket))
            server.configureBlocking(false)
            val workerProcess =
                ProcessBuilder(
                    javaBin,
                    "-cp",
                    runtimeCp.joinToString(File.pathSeparator),
                    "dev.mazewall.portal.worker.PortalWorkerMain",
                    PortalWorkerArgs.DEV_UNCONTAINED_SOCKET,
                    devSocket.toString(),
                ).apply {
                    environment()[PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV] = "true"
                    redirectErrorStream(true)
                }.start()
            val workerOut = workerProcess.inputStream.readAllBytes().decodeToString()
            assertTrue(workerProcess.waitFor(10L, TimeUnit.SECONDS), "worker did not exit:\n$workerOut")
            assertNotEquals(0, workerProcess.exitValue(), "worker unexpectedly succeeded:\n$workerOut")
            assertTrue(
                workerOut.contains(PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV),
                "Expected kill-switch diagnostic from worker, got:\n$workerOut",
            )
            assertEquals(null, server.accept(), "worker unexpectedly connected before kill-switch check")
        }

        // 2. Host subprocess calling ProcessBroker.start() / Portals.isolate with CrossPlatformDevOnly under kill switch must fail closed.
        val probeJar = compileJar(tempDir, "host-killswitch-probe.jar", hostKillSwitchProbeSources(), runtimeCp)
        val hostProcess =
            ProcessBuilder(
                javaBin,
                "-cp",
                (runtimeCp + listOf(probeJar)).joinToString(File.pathSeparator),
                "test.devcontainment.HostKillSwitchProbe",
            ).apply {
                environment()[PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV] = "true"
                redirectErrorStream(true)
            }.start()
        val hostOut = hostProcess.inputStream.readAllBytes().decodeToString()
        assertTrue(hostProcess.waitFor(10L, TimeUnit.SECONDS), "host probe did not exit:\n$hostOut")
        assertNotEquals(0, hostProcess.exitValue(), "host probe unexpectedly succeeded:\n$hostOut")
        assertTrue(
            hostOut.contains(PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV),
            "Expected kill-switch diagnostic from host broker, got:\n$hostOut",
        )
    }

    @Test
    fun `CrossPlatformDevOnly fails closed on unsupported kernel-only features`(
        @TempDir tempDir: Path,
    ) {
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "dev-neg-contract.jar", devContractSources(), emptyList())
        val implJar = compileJar(tempDir, "dev-neg-impl.jar", devImplSources(), listOf(contractJar))
        val cp = runtimeCp + listOf(contractJar, implJar)
        val grantDir = Files.createDirectory(tempDir.resolve("grants"))
        val dummyDigest = "0".repeat(64)

        // Capability.ReadFd contract parameter
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevReadFdService::class.java,
                implementationClassName = "test.devcontainment.UnusedReadFdImpl",
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }

        // Non-empty grantRoots
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        grantRoots = PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("data"), grantDir)),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }

        // PortalNativeImageSpec
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        nativeImage = PortalNativeImageSpec(tempDir.resolve("fake-native"), dummyDigest),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }

        // PortalNativeLibrarySpec
        val nativeLibSpec =
            PortalNativeLibrarySpec(
                libraries = listOf(PortalNativeLibraryArtifact("libfake.so", tempDir.resolve("libfake.so"), dummyDigest)),
                allowedDependencies = setOf("libc.so.6"),
                adapterModuleName = "test.adapter",
                adapterModuleJar = tempDir.resolve("adapter.jar"),
                adapterModuleSha256 = dummyDigest,
            )
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        nativeLibrary = nativeLibSpec,
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }

        // PortalDenialObservation
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        options = PortalRuntimeOptions(observation = PortalDenialObservation(tempDir.resolve("audit.sock"))),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }

        // PortalLaunchProfile.isolated
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        launchProfile = PortalLaunchProfile.isolated(tempDir.resolve("isolated.sock")),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }

        // Linux cgroups (cgroupRoot + workerProfile memoryMaxBytes)
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        cgroupRoot = tempDir,
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        workerProfile = PortalWorkerProfile(maxHeapBytes = 32L * 1024 * 1024, memoryMaxBytes = 128L * 1024 * 1024),
                        cgroupRoot = tempDir,
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }

        // Ephemeral scratch dir & RLIMIT_NOFILE
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        scratch = PortalScratchPolicy.EphemeralDir(),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = cp,
                        workerProfile =
                            PortalWorkerProfile(
                                resources = PortalWorkerResourceLimits.of(maxOpenFiles = 128),
                            ),
                        containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                    ),
            )
        }
    }

    @Test
    fun `LinuxContainerSeccompOnly skips Landlock while actively enforcing TSYNC Seccomp end to end`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "seccomp-only-contract.jar", devContractSources(), emptyList())
        val implJar = compileJar(tempDir, "seccomp-only-impl.jar", devImplSources(), listOf(contractJar))
        val handlerJar = compileJar(tempDir, "seccomp-only-raw.jar", rawHandlerSources(), runtimeCp)
        val readableFile = Files.writeString(tempDir.resolve("container-readable.txt"), "seccomp-only-readable")

        Portals
            .isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1),
                        containmentPolicy = PortalContainmentPolicy.LinuxContainerSeccompOnly,
                    ),
            ).use { isolated ->
                assertEquals("dev:hello:container", isolated.service.greet("container"))

                val report = isolated.service.probeSeccompAndFs(readableFile.toString())
                val lines =
                    report
                        .lineSequence()
                        .filter { it.isNotEmpty() }
                        .associate { it.substringBefore('=') to it.substringAfter('=') }

                // Landlock is skipped under --seccomp-only, so host-readable files remain accessible.
                assertEquals("read:seccomp-only-readable", lines["file"], report)
                // TSYNC Seccomp-BPF remains actively enforced (TCP sockets and fork/exec are denied).
                assertTrue(lines["tcp_socket"].orEmpty().startsWith("denied:"), report)
                assertTrue(lines["fork_exec"].orEmpty().startsWith("denied:"), report)
            }

        RawPortal
            .builder(RAW_HANDLER_CLASS_NAME, runtimeCp, listOf(handlerJar))
            .containmentPolicy(PortalContainmentPolicy.LinuxContainerSeccompOnly)
            .limits(PortalRuntimeLimits(workers = 1))
            .open()
            .use { raw ->
                assertEquals(
                    "raw:ping:seccomp-only",
                    raw.invoke("ping", "seccomp-only".toByteArray(Charsets.UTF_8)).decodeToString(),
                )
            }

        // Kernel features requiring Landlock stay rejected under LinuxContainerSeccompOnly.
        val dummyDigest = "0".repeat(64)
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        nativeImage = PortalNativeImageSpec(tempDir.resolve("fake-native"), dummyDigest),
                        containmentPolicy = PortalContainmentPolicy.LinuxContainerSeccompOnly,
                    ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = DevContainmentService::class.java,
                implementationClassName = IMPL_CLASS_NAME,
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        scratch = PortalScratchPolicy.EphemeralDir(),
                        containmentPolicy = PortalContainmentPolicy.LinuxContainerSeccompOnly,
                    ),
            )
        }
    }

    @Test
    fun `CrossPlatformDevOnly executes RPC and outbound PortalBlob under --illegal-native-access=deny on host and worker`(
        @TempDir tempDir: Path,
    ) {
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "no-ffm-contract.jar", PortalOutboundBulkFixtures.isolateContractSources(), runtimeCp)
        val implJar = compileJar(tempDir, "no-ffm-impl.jar", PortalOutboundBulkFixtures.isolateImplSources(), runtimeCp + listOf(contractJar))
        val probeJar = compileJar(tempDir, "no-ffm-host-probe.jar", noFfmHostProbeSources(), runtimeCp + listOf(contractJar))
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val workerCpArg = (runtimeCp + listOf(contractJar, implJar)).joinToString(File.pathSeparator)
        val customHostTmp = Files.createDirectory(tempDir.resolve("custom-host-tmp")).toRealPath()
        val beforeArtifacts = listDevTempArtifacts(customHostTmp)
        val hostProcess =
            ProcessBuilder(
                javaBin,
                "--illegal-native-access=deny",
                "-Djava.io.tmpdir=$customHostTmp",
                "-cp",
                (runtimeCp + listOf(contractJar, probeJar)).joinToString(File.pathSeparator),
                "test.devcontainment.NoFfmDevProbe",
                workerCpArg,
            ).apply {
                redirectErrorStream(true)
            }.start()
        val output = hostProcess.inputStream.readAllBytes().decodeToString()
        assertTrue(hostProcess.waitFor(45L, TimeUnit.SECONDS), "no-FFM host probe timed out:\n$output")
        assertEquals(0, hostProcess.exitValue(), "no-FFM host probe failed under --illegal-native-access=deny:\n$output")
        assertTrue(output.contains("NO_FFM_DEV_OK"), "Missing success marker:\n$output")
        assertFalse(output.contains("WARNING: A restricted method"), "Unexpected restricted native access warning:\n$output")
        assertFalse(output.contains("IllegalCallerException"), "Unexpected IllegalCallerException:\n$output")
        val leakedArtifacts = listDevTempArtifacts(customHostTmp) - beforeArtifacts
        assertTrue(leakedArtifacts.isEmpty(), "Leaked dev temp dirs/blob files: $leakedArtifacts")
    }

    private fun listDevSocketDirs(tmpRoot: Path): Set<Path> =
        Files.list(tmpRoot).use { stream ->
            stream
                .filter { Files.isDirectory(it) && it.fileName.toString().startsWith("mzw-") }
                .toList()
                .toSet()
        }

    private fun listDevTempArtifacts(tmpRoot: Path): Set<Path> =
        Files.list(tmpRoot).use { stream ->
            stream
                .filter {
                    val name = it.fileName.toString()
                    name.startsWith("mzw-") || name.startsWith("mzw-dev-") || name.startsWith("mzw-blob-")
                }.toList()
                .toSet()
        }

    private fun devContractSources(): Map<String, String> =
        mapOf(
            "test.devcontainment.DevContainmentService" to
                """
                package test.devcontainment;
                public interface DevContainmentService {
                    String greet(String name);
                    String sleepMillis(long millis);
                    String probeSeccompAndFs(String filePath);
                    String fail(String message);
                }
                """.trimIndent(),
        )

    private fun devImplSources(): Map<String, String> =
        mapOf(
            IMPL_CLASS_NAME to
                """
                package test.devcontainment;
                import java.net.InetSocketAddress;
                import java.net.Socket;
                import java.nio.file.Files;
                import java.nio.file.Path;
                public final class DevContainmentServiceImpl implements DevContainmentService {
                    @Override
                    public String greet(String name) {
                        return "dev:hello:" + name;
                    }
                    @Override
                    public String sleepMillis(long millis) {
                        try {
                            new java.util.concurrent.CountDownLatch(1).await(millis, java.util.concurrent.TimeUnit.MILLISECONDS);
                        } catch (InterruptedException interrupted) {
                            Thread.currentThread().interrupt();
                        }
                        return "slept:" + millis;
                    }
                    @Override
                    public String probeSeccompAndFs(String filePath) {
                        StringBuilder out = new StringBuilder();
                        try {
                            out.append("file=read:").append(Files.readString(Path.of(filePath)).trim()).append('\n');
                        } catch (Throwable t) {
                            out.append("file=denied:").append(t.getClass().getSimpleName()).append('\n');
                        }
                        try (Socket s = new Socket()) {
                            s.connect(new InetSocketAddress("127.0.0.1", 1), 500);
                            out.append("tcp_socket=allowed\n");
                        } catch (Throwable t) {
                            out.append("tcp_socket=denied:").append(t.getClass().getSimpleName()).append('\n');
                        }
                        try {
                            new ProcessBuilder("/bin/true").start().destroyForcibly();
                            out.append("fork_exec=allowed\n");
                        } catch (Throwable t) {
                            out.append("fork_exec=denied:").append(t.getClass().getSimpleName()).append('\n');
                        }
                        return out.toString();
                    }
                    @Override
                    public String fail(String message) {
                        throw new IllegalStateException("worker-fail:" + message);
                    }
                }
                """.trimIndent(),
        )

    private fun rawHandlerSources(): Map<String, String> =
        mapOf(
            RAW_HANDLER_CLASS_NAME to
                """
                package test.devraw;
                import dev.mazewall.portal.Capability;
                import dev.mazewall.portal.RawPortalHandler;
                import java.nio.charset.StandardCharsets;
                import java.util.List;
                public final class DevRawHandler implements RawPortalHandler {
                    @Override
                    public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                        if ("fail".equals(toolId)) {
                            throw new IllegalStateException("raw-error:" + new String(payload, StandardCharsets.UTF_8));
                        }
                        return ("raw:" + toolId + ":" + new String(payload, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
                    }
                }
                """.trimIndent(),
        )

    private fun hostKillSwitchProbeSources(): Map<String, String> =
        mapOf(
            "test.devcontainment.HostKillSwitchProbe" to
                """
                package test.devcontainment;
                import dev.mazewall.portal.PortalContainmentPolicy;
                import dev.mazewall.portal.PortalIsolateConfig;
                import dev.mazewall.portal.Portals;
                public final class HostKillSwitchProbe {
                    public interface DummyContract {
                        String ping(String v);
                    }
                    public static void main(String[] args) {
                        PortalIsolateConfig cfg = PortalIsolateConfig.builder()
                            .containmentPolicy(PortalContainmentPolicy.CrossPlatformDevOnly.INSTANCE)
                            .build();
                        Portals.isolate(DummyContract.class, "test.devcontainment.UnusedImpl", cfg);
                    }
                }
                """.trimIndent(),
        )

    private fun noFfmHostProbeSources(): Map<String, String> =
        mapOf(
            "test.devcontainment.NoFfmDevProbe" to
                """
                package test.devcontainment;
                import dev.mazewall.portal.IsolatedPortal;
                import dev.mazewall.portal.PortalBlob;
                import dev.mazewall.portal.PortalContainmentPolicy;
                import dev.mazewall.portal.PortalIsolateConfig;
                import dev.mazewall.portal.PortalRuntimeLimits;
                import dev.mazewall.portal.Portals;
                import java.io.ByteArrayInputStream;
                import java.io.File;
                import java.nio.file.Path;
                import java.security.MessageDigest;
                import java.util.Arrays;
                import java.util.List;
                import test.outbound.OutboundBlobService;
                public final class NoFfmDevProbe {
                    public static void main(String[] args) throws Exception {
                        List<Path> workerCp = Arrays.stream(args[0].split(File.pathSeparator))
                            .filter(s -> !s.isBlank())
                            .map(Path::of)
                            .toList();
                        PortalIsolateConfig cfg = PortalIsolateConfig.builder()
                            .workerClasspath(workerCp)
                            .limits(PortalRuntimeLimits.builder().workers(1).build())
                            .containmentPolicy(PortalContainmentPolicy.CrossPlatformDevOnly.INSTANCE)
                            .build();
                        try (IsolatedPortal<OutboundBlobService> portal =
                                Portals.isolate(OutboundBlobService.class, "${PortalOutboundBulkFixtures.ISOLATE_IMPL_CLASS_NAME}", cfg)) {
                            String status = portal.getService().checkMemfdDenied();
                            if (!"worker-scope-ok".equals(status)) {
                                throw new AssertionError("Unexpected status: " + status);
                            }
                            int nineMiB = 9 * 1024 * 1024;
                            try (PortalBlob b1 = portal.getService().produceBytes(nineMiB, 11)) {
                                verifyPattern(b1, nineMiB, 11, "produceBytes-9MiB");
                            }
                            try (PortalBlob b2 = portal.getService().produceStream(nineMiB, 19)) {
                                verifyPattern(b2, nineMiB, 19, "produceStream-9MiB");
                            }
                            byte[] raw = new byte[nineMiB];
                            byte[] expectedFlipped = new byte[nineMiB];
                            for (int i = 0; i < raw.length; i++) {
                                byte v = (byte) ((i * 17 + 5) & 0xFF);
                                raw[i] = v;
                                expectedFlipped[i] = (byte) (v ^ 0x5A);
                            }
                            byte[] expectedSha = MessageDigest.getInstance("SHA-256").digest(expectedFlipped);
                            try (PortalBlob in = PortalBlob.fromBytes(raw);
                                 PortalBlob out = portal.getService().echoBlob(in)) {
                                verifySha(out, nineMiB, expectedSha, "echoBlob-fromBytes-9MiB");
                            }
                            try (PortalBlob in = PortalBlob.fromStream(new ByteArrayInputStream(raw), nineMiB);
                                 PortalBlob out = portal.getService().echoBlob(in)) {
                                verifySha(out, nineMiB, expectedSha, "echoBlob-fromStream-9MiB");
                            }
                        }
                        System.out.println("NO_FFM_DEV_OK");
                    }
                    private static void verifyPattern(PortalBlob blob, int size, int seed, String label) throws Exception {
                        byte[] expected = new byte[size];
                        for (int i = 0; i < size; i++) expected[i] = (byte) ((i * 31 + seed) ^ (i >>> 12));
                        verifySha(blob, size, MessageDigest.getInstance("SHA-256").digest(expected), label);
                    }
                    private static void verifySha(PortalBlob blob, int size, byte[] expectedSha, String label) throws Exception {
                        if (blob.getSizeBytes() != size) {
                            throw new AssertionError(label + " bad size: " + blob.getSizeBytes());
                        }
                        byte[] actual = blob.asInputStream().readAllBytes();
                        byte[] actualSha = MessageDigest.getInstance("SHA-256").digest(actual);
                        if (!Arrays.equals(expectedSha, actualSha)) {
                            throw new AssertionError(label + " SHA-256 mismatch");
                        }
                    }
                }
                """.trimIndent(),
        )

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: List<Path>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "dev-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqn, content) ->
                val file = srcDir.resolve(fqn.replace('.', File.separatorChar) + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, content)
                file
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val options =
                buildList {
                    add("-d")
                    add(outDir.toString())
                    if (classpath.isNotEmpty()) {
                        add("-classpath")
                        add(classpath.joinToString(File.pathSeparator))
                    }
                }
            val errors = java.io.StringWriter()
            val ok = compiler.getTask(errors, fm, null, options, null, fm.getJavaFileObjectsFromPaths(srcFiles)).call()
            assertTrue(ok, "javac failed for $jarName:\n$errors")
        }
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            Files.walk(outDir).use { stream ->
                stream.filter { Files.isRegularFile(it) }.forEach { file ->
                    val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                    out.putNextEntry(JarEntry(rel))
                    out.write(Files.readAllBytes(file))
                    out.closeEntry()
                }
            }
        }
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(jarPath, PosixFilePermissions.fromString("rw-r--r--"))
        }
        return jarPath
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)

    private companion object {
        const val IMPL_CLASS_NAME = "test.devcontainment.DevContainmentServiceImpl"
        const val RAW_HANDLER_CLASS_NAME = "test.devraw.DevRawHandler"
    }
}
