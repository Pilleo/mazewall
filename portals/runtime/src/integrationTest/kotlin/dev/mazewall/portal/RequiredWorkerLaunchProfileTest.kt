package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.internal.IncompleteBrokerCleanupException
import dev.mazewall.portal.spi.PortalParentResources
import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class RequiredWorkerLaunchProfileTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `original public config entries inherit deployment marker and explicit operator entries prepare real guests`() {
        val cp = fixture()
        val classes = directory.resolve("classes")
        val stub = directory.resolve("Nested_13_LaunchFixture_8_ContractPortalStub.java")
        Files.writeString(
            stub,
            """
            package fixture;
            import dev.mazewall.portal.*;
            @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "schema")
            public class Nested_13_LaunchFixture_8_ContractPortalStub implements LaunchFixture.Contract {
                private final dev.mazewall.portal.wire.PortalWireBroker broker;
                public Nested_13_LaunchFixture_8_ContractPortalStub(dev.mazewall.portal.wire.PortalWireBroker broker) { this.broker = broker; }
                public String region() {
                    return broker.invokeValidated(new dev.mazewall.portal.wire.PortalMethod.Generated(102030), new byte[] {1}, new Capability.ReadFd[0], bytes -> new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
                }
            }
        """.trimIndent(),
        )
        val host = directory.resolve("PublicLaunchHost.java")
        Files.writeString(
            host,
            """
            package fixture;
            import dev.mazewall.portal.*;
            import dev.mazewall.portal.spi.*;
            public class PublicLaunchHost {
                public static void main(String[] args) throws Exception {
                    if (!"legacy-region".equals(System.getenv("MAZEWALL_DEPLOYMENT_REGION"))) throw new AssertionError("host deployment marker absent");
                    if (!"host-only".equals(System.getenv("MAZEWALL_HOST_ONLY_MARKER"))) throw new AssertionError("host-only marker absent");
                    var loader = PublicLaunchHost.class.getClassLoader();
                    var artifacts = java.util.Map.of("artifact", new PortalWorkerArtifact(java.nio.file.Path.of(args[0]), args[1]));
                    var profiles = java.util.Map.of("policy", new PortalWorkerProfile());
                    var grants = PortalGrantRoots.Companion.empty();
                    var limits = new PortalRuntimeLimits();
                    var preparation = (dev.mazewall.platform.process.JvmLaunchPreparation) builder -> {
                        builder.environment().put("MAZEWALL_APPROVED_MARKER", "approved");
                        builder.environment().remove("MAZEWALL_HOST_ONLY_MARKER");
                        builder.environment().put("MAZEWALL_DEPLOYMENT_REGION", "operator-region");
                    };
                    var launch = new PortalLaunchProfile(java.util.Map.of(PortalLaunchMarker.APPROVED, "approved", PortalLaunchMarker.DEPLOYMENT_REGION, "operator-region"), java.util.Set.of(PortalLaunchMarker.HOST_ONLY), java.util.Set.of(), 2, preparation, java.util.List.of());
                    for (String mode : java.util.List.of("constructor", "load", "operator-constructor", "operator-load")) {
                        var cache = java.nio.file.Path.of(args[2], mode);
                        PortalRuntimeConfig config;
                        switch (mode) {
                            case "constructor": config = new PortalRuntimeConfig(PortalServiceManifestCatalog.INSTANCE.load(loader), artifacts, cache, profiles, null, grants, limits, java.util.Map.of("policy", PortalLaunchProfile.inheritedEnvironment()), java.util.Set.of(), null); break;
                            case "load": config = PortalRuntimeConfig.load(loader, artifacts, cache, profiles, null, grants, limits, java.util.Map.of("policy", PortalLaunchProfile.inheritedEnvironment()), java.util.Set.of()); break;
                            case "operator-constructor": config = new PortalRuntimeConfig(PortalServiceManifestCatalog.INSTANCE.load(loader), artifacts, cache, profiles, null, grants, limits, java.util.Map.of("policy", launch), java.util.Set.of("policy"), null); break;
                            case "operator-load": config = PortalRuntimeConfig.load(loader, artifacts, cache, profiles, null, grants, limits, java.util.Map.of("policy", launch), java.util.Set.of("policy")); break;
                            default: throw new AssertionError(mode);
                        }
                        try (var runtime = PortalRuntime.open(config)) {
                            String expected = mode.startsWith("operator") ? "operator-region" : "legacy-region";
                            if (!expected.equals(runtime.get(LaunchFixture.Contract.class).region())) throw new AssertionError("real guest marker mismatch: " + mode);
                        }
                        System.out.println("REAL_GUEST_" + mode);
                    }
                }
            }
        """.trimIndent(),
        )
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-classpath", cp, "-d", classes.toString(), stub.toString(), host.toString()))
        val fixtureJar = directory.resolve("fixture.jar")
        java.util.jar.JarOutputStream(Files.newOutputStream(fixtureJar)).use { jar ->
            Files.walk(classes).use { paths ->
                paths.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    jar.putNextEntry(java.util.jar.JarEntry(classes.relativize(file).toString()))
                    Files.copy(file, jar)
                    jar.closeEntry()
                }
            }
        }
        val bundle = directory.resolve("worker.zip")
        java.util.zip.ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            (System.getProperty("dev.mazewall.portal.worker.classpath").split(java.io.File.pathSeparator).map(Path::of) + listOf(fixtureJar)).forEachIndexed { index, file ->
                assertTrue(Files.isRegularFile(file) && file.toString().endsWith(".jar"), "actual packaged worker classpath required: $file")
                zip.putNextEntry(java.util.zip.ZipEntry("lib/$index-${file.fileName}"))
                Files.copy(file, zip)
                zip.closeEntry()
            }
        }
        val digest = java.util.HexFormat
            .of()
            .formatHex(
                java.security.MessageDigest
                .getInstance("SHA-256")
                .digest(Files.readAllBytes(bundle)),
            )
        val process = dev.mazewall.platform.process.JvmChildProcess.start(
            RealProcessLauncher,
            dev.mazewall.platform.process.JvmChildSpec(
                "fixture.PublicLaunchHost",
                listOf(bundle.toString(), digest, directory.resolve("cache").toString()),
                classpath = cp,
                javaAgents = dev.mazewall.platform.process.JavaAgentSelection.None,
            ),
            preparation = JvmLaunchPreparation { builder ->
                builder.environment()["MAZEWALL_DEPLOYMENT_REGION"] = "legacy-region"
                builder.environment()[HOST] = "host-only"
                builder.environment().remove(APPROVED)
            },
        )
        try {
            assertTrue(process.waitFor(60, TimeUnit.SECONDS))
            val output = process.inputStream.readAllBytes().toString(Charsets.UTF_8)
            assertEquals(0, process.exitValue(), output)
            listOf("constructor", "load", "operator-constructor", "operator-load").forEach { assertTrue("REAL_GUEST_$it" in output, output) }
        } finally {
            process.destroyForcibly()
            assertTrue(process.waitFor(5, TimeUnit.SECONDS))
        }
    }

    @Test
    fun `strict launch allows only selected nonsecret settings and refuses unexpected environment before guest entry`() {
        val worker = fixture()
        val profile = PortalLaunchProfile.strict(mapOf(PortalLaunchMarker.APPROVED to "approved"), activeProcessorCount = 2)
        for (introduceAfterPreparation in listOf(false, true)) {
            val receipts = Receipts { args, preparation ->
                args to JvmLaunchPreparation { builder ->
                    builder.environment()[HOST] = "synthetic-host-only"
                    preparation.prepare(builder)
                    if (introduceAfterPreparation) builder.environment()["MAZEWALL_UNEXPECTED_TEST_ENTRY"] = "synthetic-extra"
                }
            }
            ProcessBroker(launcher = receipts, sockets = receipts.sockets, workerClasspath = worker, launchProfile = profile).use { broker ->
                if (introduceAfterPreparation) {
                    val failure = assertFailsWith<Exception> { broker.start() }
                    val diagnostics = failure.stackTraceToString()
                    assertTrue("strict worker environment contains unexpected entries" in diagnostics, diagnostics)
                    assertFalse("GUEST_ENTERED" in diagnostics)
                    assertEquals(0, broker.spawnedWorkers())
                } else {
                    broker.start()
                    val reply = broker.call(PortalMethod.Generated(102030), byteArrayOf(), emptyList())
                    assertEquals("GUEST_ENTERED:approved:null", reply.toString(Charsets.UTF_8))
                }
            }
            receipts.assertRetired()
        }
    }

    @Test
    fun `strict worker starts with a genuinely open non cloexec descriptor in the launcher`() {
        val worker = fixture()
        val file = Files.writeString(directory.resolve("host-descriptor"), "owned launcher resource")
        val identity = PortalDescriptorIdentity.measure(file)
        val descriptor = NativeArena.ofConfined().use { arena ->
            LinuxNative.fileSystem.open(arena.allocateFrom(file.toString()), OpenFlags(NativeConstants.O_RDONLY)).getFdOrThrow("open launcher canary")
        }
        try {
            val flags = Files.readAllLines(Path.of("/proc/self/fdinfo/${descriptor.value}")).single { it.startsWith("flags:") }
            assertEquals(0, flags.substringAfter(':').trim().toInt(8) and NativeConstants.O_CLOEXEC)
            assertEquals(identity, PortalDescriptorIdentity.measure(Path.of("/proc/self/fd/${descriptor.value}")))
            val receipts = Receipts()
            receipts.beforeReturn = { child ->
                val reader = child.inputStream.bufferedReader()
                assertEquals("MAZEWALL_PORTAL_PARENT_AUTH_PENDING", CompletableFuture.supplyAsync(reader::readLine).get(5, TimeUnit.SECONDS))
                assertFalse(childHasDescriptor(child, identity))
            }
            ProcessBroker(launcher = receipts, sockets = receipts.sockets, workerClasspath = worker, launchProfile = PortalLaunchProfile.strict()).use { broker ->
                broker.start()
                assertEquals("alive", broker.echo("alive"))
            }
            receipts.assertRetired()
        } finally {
            RealSocketManager.close(descriptor)
        }
    }

    @Test
    fun `strict launch rejects an undeclared open startup descriptor before guest entry`() {
        val worker = fixture()
        val canary = Files.writeString(directory.resolve("startup-canary"), "owned startup resource")
        val identity = PortalDescriptorIdentity.measure(canary)
        val receipts = Receipts { args, preparation ->
            val altered = args.toMutableList()
            altered[altered.indexOf("dev.mazewall.portal.worker.PortalWorkerMain")] = "fixture.LaunchFixture"
            altered.add(1, "-Dfixture.canary=$canary")
            altered to preparation
        }
        receipts.beforeReturn = { child ->
            val reader = child.inputStream.bufferedReader()
            assertEquals("CANARY_OBSERVABLE", CompletableFuture.supplyAsync(reader::readLine).get(5, TimeUnit.SECONDS))
            assertTrue(childHasDescriptor(child, identity))
            child.outputStream.write(1)
            child.outputStream.flush()
        }
        ProcessBroker(launcher = receipts, sockets = receipts.sockets, workerClasspath = worker, launchProfile = PortalLaunchProfile.strict()).use { broker ->
            val failure = assertFailsWith<Exception> { broker.start() }
            val diagnostics = failure.stackTraceToString()
            assertTrue("strict worker descriptor inventory rejected" in diagnostics, diagnostics)
            assertFalse("GUEST_ENTERED" in diagnostics)
            assertEquals(0, broker.spawnedWorkers())
        }
        receipts.assertRetired()
    }

    private fun childHasDescriptor(
        child: Process,
        identity: PortalDescriptorIdentity,
    ): Boolean =
        Files.newDirectoryStream(Path.of("/proc/${child.pid()}/fd")).use { entries ->
            entries.any { path ->
                try {
                    PortalDescriptorIdentity.measure(path) == identity
                } catch (_: java.nio.file.NoSuchFileException) {
                    false
                }
            }
        }

    @Test
    fun `selected synthetic environment and acquired forbidden resource permit genuine worker and guest`() {
        val fixture = fixture()
        val canary = Files.writeString(directory.resolve("canary"), "acquired canary")
        FileChannel.open(canary, StandardOpenOption.READ).use {
            val identity = PortalDescriptorIdentity.measure(canary)
            val receipts = Receipts()
            val profile = PortalLaunchProfile(mapOf(PortalLaunchMarker.APPROVED to "approved"), setOf(PortalLaunchMarker.HOST_ONLY), setOf(identity), preparation = operatorPreparation())
            ProcessBroker(launcher = receipts, sockets = receipts.sockets, workerClasspath = fixture, launchProfile = profile).use { broker ->
                broker.start()
                assertEquals("GUEST_ENTERED:approved:null", broker.call(PortalMethod.Generated(102030), byteArrayOf(), emptyList()).toString(Charsets.UTF_8))
                assertEquals("alive", broker.echo("alive"))
                val probeBuilder = ProcessBuilder("true")
                probeBuilder.environment()["JAVA_TOOL_OPTIONS"] = "-Xmx1m"
                requireNotNull(receipts.prepared).prepare(probeBuilder)
                assertEquals("approved", probeBuilder.environment()[APPROVED])
                assertFalse(HOST in probeBuilder.environment())
                assertFalse("JAVA_TOOL_OPTIONS" in probeBuilder.environment())
            }
            receipts.assertRetired()
        }
    }

    @Test
    fun `actual environment mismatch missing contract and unsupported contract have native zero guest entry`() {
        val fixture = fixture()
        for (mode in listOf("missing", "unsupported", "mismatch", "host-only", "wrong-identity")) {
            val receipts = Receipts { args, preparation ->
                val altered = args.toMutableList()
                val index = altered.indexOf("--launch-contract")
                when (mode) {
                    "missing" -> {
                        altered.removeAt(index + 1)
                        altered.removeAt(index)
                    }
                    "unsupported" -> altered[index + 1] = java.util.Base64
                        .getUrlEncoder()
                        .withoutPadding()
                        .encodeToString("format=99\n".toByteArray())
                    "mismatch", "host-only" -> Unit
                    "wrong-identity" -> {
                        altered[index + 1] =
                            PortalLaunchProfile(
                                mapOf(PortalLaunchMarker.APPROVED to "different-authority"),
                                setOf(PortalLaunchMarker.HOST_ONLY),
                                preparation = operatorPreparation(),
                            ).contract().argument()
                    }
                }
                altered to JvmLaunchPreparation { builder ->
                    preparation.prepare(builder)
                    when (mode) {
                        "mismatch" -> builder.environment()[APPROVED] = "wrong"
                        "host-only" -> builder.environment()[HOST] = "synthetic-host-only"
                        "wrong-identity" -> builder.environment()[APPROVED] = "different-authority"
                    }
                }
            }
            ProcessBroker(launcher = receipts, sockets = receipts.sockets, workerClasspath = fixture, launchProfile = selectedProfile()).use { broker ->
                val failure = assertFailsWith<Exception>(mode) { broker.start() }
                val diagnostics = failure.suppressed.joinToString { it.message.orEmpty() }
                val reason = when (mode) {
                    "missing" -> "missing or duplicate required launch contract"
                    "unsupported" -> "unsupported required launch contract"
                    "mismatch" -> "declared child marker does not match launch contract"
                    "host-only" -> "declared absent child marker is present"
                    "wrong-identity" -> "parent startup authorization does not match"
                    else -> error("unknown test mode")
                }
                assertTrue(reason in failure.stackTraceToString(), "$mode must reject for its actual launch condition: ${failure.stackTraceToString()}")
                assertFalse("GUEST_ENTERED" in diagnostics, "$mode must reject before real guest constructor")
                assertEquals(0, broker.spawnedWorkers())
                assertEquals(0, broker.provisionalWorkers())
                assertEquals(0, broker.trackedWorkers())
            }
            receipts.assertRetired()
        }
    }

    @Test
    fun `selected launch cancellation and expiry retain actual child until physical retirement`() {
        val fixture = fixture()
        for (cancel in listOf(true, false)) {
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val receipts = Receipts()
            receipts.beforeReturn = { child ->
                assertEquals("MAZEWALL_PORTAL_PARENT_AUTH_PENDING", CompletableFuture.supplyAsync { child.inputStream.bufferedReader().readLine() }.get(5, TimeUnit.SECONDS))
                entered.countDown()
                if (cancel) assertTrue(release.await(10, TimeUnit.SECONDS)) else assertFalse(release.await(2100, TimeUnit.MILLISECONDS))
            }
            val broker =
                ProcessBroker(
                    launcher = receipts,
                    sockets = receipts.sockets,
                    workerClasspath = fixture,
                    launchProfile = selectedProfile(),
                    limits = PortalRuntimeLimits(startupTimeout = java.time.Duration.ofMillis(if (cancel) 10_000L else 2000L), closeTimeout = java.time.Duration.ofMillis(5_000L)),
                )
            val startup = CompletableFuture.supplyAsync { runCatching { broker.start() }.exceptionOrNull() }
            var primary: Throwable? = null
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertTrue(receipts.child!!.isAlive)
                if (cancel) {
                    val closeReturned = CompletableFuture<Throwable?>()
                    val closeInterrupted = AtomicBoolean()
                    val closer = Thread.ofPlatform().unstarted {
                        val failure = runCatching { broker.close() }.exceptionOrNull()
                        closeInterrupted.set(Thread.currentThread().isInterrupted)
                        closeReturned.complete(failure)
                    }
                    try {
                        closer.start()
                        dev.mazewall.testing.awaitCondition(java.time.Duration.ofSeconds(5), "selected launch entered close") {
                            broker.lifecycleState() == ProcessBrokerLifecycle.Closing
                        }
                        closer.interrupt()
                        val failure = closeReturned.get(5, TimeUnit.SECONDS)
                        assertTrue(failure is IncompleteBrokerCleanupException, failure?.stackTraceToString().orEmpty())
                        assertTrue(closeInterrupted.get(), "incomplete close must preserve its caller interruption")
                        assertEquals(1, broker.provisionalWorkers(), "held launch still physically owns actual child")
                        assertTrue(receipts.child!!.isAlive)
                    } finally {
                        release.countDown()
                        closer.join(5_000)
                        assertFalse(closer.isAlive, "the actual close caller must physically end")
                    }
                }
                val failure = requireNotNull(startup.get(8, TimeUnit.SECONDS))
                assertFalse("GUEST_ENTERED" in failure.suppressed.joinToString { it.message.orEmpty() })
                broker.close()
                assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
                receipts.assertRetired()
            } catch (failure: Throwable) {
                primary = failure
                throw failure
            } finally {
                release.countDown()
                val cleanup = ResourceRetirement()
                cleanup.attempt { startup.handle { _, _ -> Unit }.get(8, TimeUnit.SECONDS) }
                cleanup.attempt { broker.close() }
                cleanup.finishFailure()?.let { throw CleanupFailures.merge(primary, it) }
            }
        }
    }

    @Test
    fun `operator preparation failure preserves cause and retires actual listener without child acquisition`() {
        val receipts = Receipts()
        val primary = java.io.IOException("operator preparation failed")
        val profile = PortalLaunchProfile(preparation = JvmLaunchPreparation { throw primary })
        ProcessBroker(launcher = receipts, sockets = receipts.sockets, workerClasspath = fixture(), launchProfile = profile).use { broker ->
            assertSame(primary, assertFailsWith<java.io.IOException> { broker.start() })
            assertEquals(null, receipts.child)
            assertEquals(0, broker.provisionalWorkers())
            assertEquals(0, broker.spawnedWorkers())
            assertTrue(receipts.acquired.isNotEmpty())
            receipts.acquired.forEach { owner -> assertEquals(1, receipts.retired.count { it === owner }) }
            assertFalse(Files.exists(requireNotNull(receipts.endpoint)))
            assertFalse(Files.exists(requireNotNull(receipts.endpoint).parent))
        }
    }

    @Test
    fun `owned delegated cgroup applies finite controls before permit and retires real guest`() {
        val root = delegatedCgroupRoot()
        val receipts = Receipts().apply { beforeReturn = ::awaitPendingAuthorization }
        var attached: Path? = null
        var checkedBeforePermit = false
        val sockets = object : SocketManager by receipts.sockets {
            override fun accept(
                serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                // No peer has been returned to the broker, so it cannot have sent a permit.
                val pid = requireNotNull(receipts.child).pid()
                val group = Files.list(root).use { paths -> paths.filter { it.fileName.toString().startsWith("portal-$pid-") }.toList().single() }
                attached = group
                assertEquals("268435456", Files.readString(group.resolve("memory.max")).trim())
                assertEquals("50000 100000", Files.readString(group.resolve("cpu.max")).trim())
                assertEquals("512", Files.readString(group.resolve("pids.max")).trim())
                assertTrue(Files.readString(group.resolve("pids.current")).trim().toInt() in 1..512)
                assertEquals(listOf(pid.toString()), Files.readAllLines(group.resolve("cgroup.procs")))
                val membership = Files.readString(Path.of("/proc/$pid/cgroup"))
                val parent = workerTestMembership().parent
                assertEquals("0::${parent.resolve(group.fileName)}\n", membership)
                checkedBeforePermit = true
                println("CGROUP_BEFORE_PERMIT pid=$pid directory=$group memory.max=268435456 cpu.max=50000,100000 pids.max=512 membership=${membership.trim()}")
                return receipts.sockets.accept(serverFd)
            }
        }
        val broker = ProcessBroker(
            launcher = receipts,
            sockets = sockets,
            workerClasspath = fixture(),
            launchProfile = selectedProfile(),
            cgroupRoot = root,
            workerProfile = PortalWorkerProfile(
                maxHeapBytes = 64L * 1024 * 1024,
                memoryMaxBytes = 256L * 1024 * 1024,
                cpuLimit = PortalCpuLimit(java.time.Duration.ofMillis(50), java.time.Duration.ofMillis(100)),
                maxTasks = 512,
            ),
        )
        broker.use {
            broker.start() // Validates the worker's independent membership in ACK and format-2 readiness.
            assertTrue(checkedBeforePermit)
            assertEquals(1, broker.spawnedWorkers())
            assertEquals(requireNotNull(attached).toString(), broker.cgroupUsage.single().directory)
            assertEquals("GUEST_ENTERED:approved:null", broker.call(PortalMethod.Generated(102030), byteArrayOf(), emptyList()).toString(Charsets.UTF_8))
            val group = requireNotNull(attached)
            val before = Files.readString(group.resolve("memory.current")).trim().toLong()
            val retained = broker.call(PortalMethod.Generated(102030), byteArrayOf(42), emptyList()).toString(Charsets.UTF_8)
            assertEquals("RETAINED_BYTES=8388608", retained)
            val current = Files.readString(group.resolve("memory.current")).trim().toLong()
            val peakFile = group.resolve("memory.peak")
            val peak = if (Files.notExists(peakFile)) null else Files.readString(peakFile).trim().toLong()
            assertTrue(current in 1..268435456)
            if (peak != null) assertTrue(peak >= current)
            assertTrue("oom_kill 0" in Files.readAllLines(group.resolve("memory.events")))
            println("CGROUP_BOUNDED_MEMORY pid=${requireNotNull(receipts.child).pid()} $retained before=$before current=$current peak=$peak")
            println("CGROUP_READY_AND_GUEST pid=${requireNotNull(receipts.child).pid()} resources=${PortalParentResources.measure(requireNotNull(receipts.child).pid(), true)}")
        }
        receipts.assertRetired()
        assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
        assertEquals(0, broker.trackedWorkers())
        assertEquals(0, broker.provisionalWorkers())
        assertFalse(Files.exists(requireNotNull(attached)))
        println(
            "CGROUP_PHYSICAL_END pid=${requireNotNull(
                receipts.child,
            ).pid()} childExit=${requireNotNull(receipts.child).exitValue()} sockets=${receipts.retired.size} pump=ended endpoint=deleted cgroup=deleted",
        )
    }

    @Test
    fun `task cap below live JVM thread count rejects before permit and removes child cgroup`() {
        val root = delegatedCgroupRoot()
        val receipts = Receipts().apply { beforeReturn = ::awaitPendingAuthorization }
        ProcessBroker(
            launcher = receipts,
            sockets = receipts.sockets,
            workerClasspath = fixture(),
            cgroupRoot = root,
            workerProfile = PortalWorkerProfile(maxTasks = 1),
        ).use { broker ->
            val failure = assertFailsWith<PortalCgroupUnavailableException> { broker.start() }
            assertTrue(failure.message.orEmpty().contains("exceeds pids.max=1"), failure.message)
            assertEquals(0, broker.spawnedWorkers())
            assertEquals(0, broker.provisionalWorkers())
        }
        receipts.assertRetired()
        val prefix = "portal-${requireNotNull(receipts.child).pid()}-"
        assertTrue(Files.list(root).use { paths -> paths.noneMatch { it.fileName.toString().startsWith(prefix) } })
    }

    private fun delegatedCgroupRoot(): Path {
        val supplied = System.getenv("MAZEWALL_TEST_DELEGATED_CGROUP_ROOT")
        assumeTrue(supplied != null, "PREREQUISITE: fresh owned delegated cgroup v2 unit with cpu, memory, and pids controllers")
        val root = Path.of(requireNotNull(supplied))
        assertEquals("cgroup2", Files.getFileStore(root).type(), "explicit required root must be genuine cgroup v2")
        assertEquals("runner", workerTestMembership().fileName.toString())
        val runnerPids = Files.readAllLines(root.resolve("runner/cgroup.procs"))
        assertTrue(ProcessHandle.current().pid().toString() in runnerPids, "test JVM must belong to the supplied owned unit's runner subgroup")
        return root
    }

    private fun workerTestMembership(): Path = Path.of(Files.readString(Path.of("/proc/self/cgroup")).trim().removePrefix("0::"))

    private fun awaitPendingAuthorization(child: Process) {
        try {
            assertEquals(
                "MAZEWALL_PORTAL_PARENT_AUTH_PENDING",
                CompletableFuture.supplyAsync { child.inputStream.bufferedReader().readLine() }.get(5, TimeUnit.SECONDS),
            )
        } catch (failure: Throwable) {
            child.destroyForcibly()
            assertTrue(child.waitFor(5, TimeUnit.SECONDS))
            throw failure
        }
    }

    @Test
    fun `worker open file cap applies both limits before parent authorization without cgroup delegation`() {
        val receipts = Receipts().apply { beforeReturn = ::awaitPendingAuthorization }
        val sockets = object : SocketManager by receipts.sockets {
            override fun accept(
                serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                val pid = requireNotNull(receipts.child).pid()
                val row = Files.readAllLines(Path.of("/proc/$pid/limits")).single { it.startsWith("Max open files") }
                val limits = row
                    .removePrefix("Max open files")
                    .trim()
                    .split(Regex("\\s+"))
                    .take(2)
                assertTrue(limits.size == 2 && limits.all { (it.toIntOrNull() ?: 0) in 1..256 }, row)
                return receipts.sockets.accept(serverFd)
            }
        }
        ProcessBroker(
            launcher = receipts,
            sockets = sockets,
            workerClasspath = fixture(),
            launchProfile = selectedProfile(),
            workerProfile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(maxOpenFiles = 256)),
        ).use { broker ->
            broker.start()
            assertEquals(1, broker.spawnedWorkers())
            assertEquals("alive", broker.echo("alive"))
        }
        receipts.assertRetired()
    }

    @Test
    fun `missing worker file cap cannot authorize a worker`() {
        val receipts = Receipts { args, preparation ->
            val altered = args.toMutableList()
            val cap = altered.indexOf("--worker-max-open-files")
            if (cap >= 0) {
                repeat(2) { altered.removeAt(cap) }
            }
            altered to preparation
        }
        ProcessBroker(
            launcher = receipts,
            sockets = receipts.sockets,
            workerClasspath = fixture(),
            workerProfile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(maxOpenFiles = 1)),
        ).use { broker ->
            val failure = assertFailsWith<Exception> { broker.start() }
            assertTrue(failure.message.orEmpty().contains("open-file limit"), failure.message)
            assertEquals(0, broker.spawnedWorkers())
        }
        receipts.assertRetired()
    }

    @Test
    fun `worker file cap too small for startup fails closed and reaps child`() {
        val receipts = Receipts()
        ProcessBroker(
            launcher = receipts,
            sockets = receipts.sockets,
            workerClasspath = fixture(),
            workerProfile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(maxOpenFiles = 1)),
        ).use { broker ->
            assertFailsWith<Exception> { broker.start() }
            assertEquals(0, broker.spawnedWorkers())
            assertEquals(0, broker.provisionalWorkers())
        }
        receipts.assertRetired()
    }

    @Test
    fun `delegated block device rates are visible before permit and a nonexistent device rejects startup`() {
        val root = delegatedCgroupRoot()
        val device = System.getenv("MAZEWALL_TEST_BLOCK_IO_DEVICE")
        assumeTrue(device != null, "PREREQUISITE: whole block device for native io.max verification")
        val identity = requireNotNull(device).split(':').map(String::toInt)
        val requested = PortalBlockIoLimit(identity[0], identity[1], readBytesPerSecond = 1024L * 1024L, writeOperationsPerSecond = 128)
        val receipts = Receipts().apply { beforeReturn = ::awaitPendingAuthorization }
        val sockets = object : SocketManager by receipts.sockets {
            override fun accept(
                serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                val pid = requireNotNull(receipts.child).pid()
                val matching = Files.list(root).use { paths -> paths.filter { it.fileName.toString().startsWith("portal-$pid-") }.toList().single() }
                val rates = Files.readAllLines(matching.resolve("io.max"))
                assertTrue(rates.any { it.startsWith("$device ") && "rbps=1048576" in it && "wiops=128" in it }, rates.toString())
                return receipts.sockets.accept(serverFd)
            }
        }
        ProcessBroker(
            launcher = receipts,
            sockets = sockets,
            workerClasspath = fixture(),
            cgroupRoot = root,
            workerProfile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(blockIo = listOf(requested))),
        ).use { broker ->
            broker.start()
            assertEquals("alive", broker.echo("alive"))
        }
        receipts.assertRetired()

        assertFalse(Files.exists(Path.of("/sys/dev/block/4095:1048575")))
        val rejected = Receipts().apply { beforeReturn = ::awaitPendingAuthorization }
        val nonexistent = PortalBlockIoLimit(4095, 1048575, readBytesPerSecond = 4096)
        ProcessBroker(
            launcher = rejected,
            sockets = rejected.sockets,
            workerClasspath = fixture(),
            cgroupRoot = root,
            workerProfile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(blockIo = listOf(nonexistent))),
        ).use { broker ->
            val failure = assertFailsWith<PortalCgroupUnavailableException> { broker.start() }
            assertTrue(failure.message.orEmpty().contains("create or attach worker cgroup"), failure.message)
            assertEquals(0, broker.spawnedWorkers())
        }
        rejected.assertRetired()
        val prefix = "portal-${requireNotNull(rejected.child).pid()}-"
        assertTrue(Files.list(root).use { paths -> paths.noneMatch { it.fileName.toString().startsWith(prefix) } })
    }

    @Test
    fun `required real cgroup setup failure reaps child without permit or guest entry`() {
        val receipts = Receipts()
        val root = Files.createDirectory(directory.resolve("undelegated"))
        Files.writeString(root.resolve("cgroup.controllers"), "memory cpu\n")
        ProcessBroker(
            launcher = receipts,
            sockets = receipts.sockets,
            workerClasspath = fixture(),
            cgroupRoot = root,
            workerProfile = PortalWorkerProfile(
                maxHeapBytes = 64L * 1024 * 1024,
                memoryMaxBytes =
            128L * 1024 * 1024,
            ),
        ).use { broker ->
            assertFailsWith<PortalCgroupUnavailableException> { broker.start() }
            assertEquals(0, broker.spawnedWorkers())
            assertEquals(0, broker.provisionalWorkers())
        }
        receipts.assertRetired()
    }

    @Test
    fun `canary is actually observable in child before forbidden resource rejection and cleanup retry`() {
        val fixture = fixture()
        val path = Files.writeString(directory.resolve("canary"), "owned resource")
        FileChannel.open(path, StandardOpenOption.READ).use {
            val identity = PortalDescriptorIdentity.measure(path)
            var observed = false
            val receipts = Receipts { args, preparation ->
                val altered = args.toMutableList()
                altered[altered.indexOf("dev.mazewall.portal.worker.PortalWorkerMain")] = "fixture.LaunchFixture"
                altered.add(1, "-Dfixture.canary=$path")
                altered to preparation
            }
            receipts.beforeReturn = { child ->
                val marker = CompletableFuture.supplyAsync { child.inputStream.bufferedReader().readLine() }.get(5, TimeUnit.SECONDS)
                assertEquals("CANARY_OBSERVABLE", marker)
                observed = Files.newDirectoryStream(Path.of("/proc/${child.pid()}/fd")).use { entries ->
                    entries.any { runCatching { PortalDescriptorIdentity.measure(it) == identity }.getOrDefault(false) }
                }
                assertTrue(observed, "negative must observe the same acquired resource in the real child")
                child.outputStream.write(1)
                child.outputStream.flush()
            }
            receipts.failNextClose = true
            val broker = ProcessBroker(launcher = receipts, sockets = receipts.sockets, workerClasspath = fixture, launchProfile = PortalLaunchProfile(forbiddenDescriptors = setOf(identity)))
            try {
                val failure = assertFailsWith<Exception> { broker.start() }
                assertTrue(observed)
                assertFalse("GUEST_ENTERED" in failure.suppressed.joinToString { it.message.orEmpty() })
                assertEquals(0, broker.spawnedWorkers())
                assertEquals(1, broker.provisionalWorkers(), "pre-native socket failure retains actual owner")
                assertFalse(receipts.child!!.isAlive)
                assertTrue(receipts.acquired.any { it === receipts.failedOwner })
                assertTrue(receipts.retired.none { it === receipts.failedOwner })
                broker.close()
                assertEquals(0, broker.provisionalWorkers())
                receipts.assertRetired()
            } finally {
                broker.close()
            }
        }
    }

    private class Receipts(
        private val alter: (List<String>, JvmLaunchPreparation) -> Pair<List<String>, JvmLaunchPreparation> = { args, preparation -> args to preparation },
    ) : ProcessLauncher by RealProcessLauncher {
        var child: Process? = null
        var prepared: JvmLaunchPreparation? = null
        var beforeReturn: (Process) -> Unit = {}
        val acquired = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        val retired = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        var failNextClose = false
        var failedOwner: FileDescriptor<*, FdState.Open, FdOwnership.Owned>? = null
        var endpoint: Path? = null
        val sockets = object : SocketManager by RealSocketManager {
            override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
                endpoint = Path.of(socketPath)
                return RealSocketManager.createUnixServer(socketPath).also(acquired::add)
            }

            override fun accept(
                serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = RealSocketManager.accept(serverFd).also(acquired::add)

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (failNextClose) {
                    failNextClose = false
                    failedOwner = fd
                    throw java.io.IOException("retryable pre-native socket cleanup")
                }
                RealSocketManager.close(fd)
                retired.add(fd)
            }
        }

        override fun startProcess(
            args: List<String>,
            redirectErrorStream: Boolean,
            preparation: JvmLaunchPreparation,
        ): Process {
            prepared = preparation
            val (actualArgs, actualPreparation) = alter(args, preparation)
            return RealProcessLauncher.startProcess(actualArgs, redirectErrorStream, actualPreparation).also {
                child = it
                beforeReturn(it)
            }
        }

        fun assertRetired() {
            val actual = requireNotNull(child)
            assertFalse(actual.isAlive)
            actual.exitValue() // Actual wait/reap, not result delivery.
            assertFalse(Files.exists(Path.of("/proc/${actual.pid()}")))
            assertTrue(acquired.isNotEmpty())
            acquired.forEach { owner -> assertEquals(1, retired.count { it === owner }) }
            assertFalse(Files.exists(requireNotNull(endpoint)))
            assertFalse(Files.exists(requireNotNull(endpoint).parent))
            assertTrue(Thread.getAllStackTraces().keys.none { it.name == "portal-worker-output" && it.isAlive }, "real output pump must physically terminate")
        }
    }

    private fun operatorPreparation(): JvmLaunchPreparation =
        JvmLaunchPreparation { builder ->
        builder.environment()[APPROVED] = "approved"
        builder.environment().remove(HOST)
    }

    private fun selectedProfile(): PortalLaunchProfile = PortalLaunchProfile(mapOf(PortalLaunchMarker.APPROVED to "approved"), setOf(PortalLaunchMarker.HOST_ONLY), preparation = operatorPreparation())

    private fun fixture(): String {
        val source = directory.resolve("LaunchFixture.java")
        Files.writeString(
            source,
            """
            package fixture;
            import dev.mazewall.portal.*;
            import dev.mazewall.portal.wire.*;
            import dev.mazewall.portal.worker.PortalWorkerMain;
            public class LaunchFixture {
                static java.io.FileInputStream canary;
                public static void main(String[] args) throws Exception {
                    canary = new java.io.FileInputStream(System.getProperty("fixture.canary"));
                    boolean observable = false;
                    try (var entries = java.nio.file.Files.newDirectoryStream(java.nio.file.Path.of("/proc/self/fd"))) {
                        for (var fd : entries) {
                            try { if (java.nio.file.Files.isSameFile(fd, java.nio.file.Path.of(System.getProperty("fixture.canary")))) observable = true; }
                            catch (java.nio.file.NoSuchFileException closed) {}
                        }
                    }
                    if (!observable) throw new AssertionError("acquired canary not visible");
                    System.out.println("CANARY_OBSERVABLE"); System.out.flush();
                    if (System.in.read() != 1) throw new AssertionError("missing release");
                    PortalWorkerMain.main(args);
                }
                public interface Contract { String region(); }
                public static class Guest implements Contract {
                    private byte[] sample;
                    public Guest() { System.out.println("GUEST_ENTERED"); System.out.flush(); }
                    public String region() { return System.getenv("MAZEWALL_DEPLOYMENT_REGION"); }
                    public int retainSample() {
                        sample = new byte[8 * 1024 * 1024];
                        java.util.Arrays.fill(sample, (byte) 1);
                        return sample.length;
                    }
                }
                @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "schema")
                public static class Dispatcher {
                    public static final Dispatcher INSTANCE = new Dispatcher();
                    public int[] getMETHOD_IDS() { return new int[] {102030}; }
                    public byte[] handle(Contract guest, PortalMethod.Generated method, byte[] payload, java.util.List<?> fds) {
                        if (payload.length == 1 && payload[0] == 42) {
                            return ("RETAINED_BYTES=" + ((Guest) guest).retainSample()).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                        }
                        if (payload.length != 0) return guest.region().getBytes(java.nio.charset.StandardCharsets.UTF_8);
                        return ("GUEST_ENTERED:" + System.getenv("$APPROVED") + ":" + System.getenv("$HOST")).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    }
                }
            }
        """.trimIndent(),
        )
        val classes = Files.createDirectories(directory.resolve("classes"))
        val classpath = System.getProperty("dev.mazewall.portal.worker.classpath")
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-classpath", classpath, "-d", classes.toString(), source.toString()))
        val root = Files.createDirectories(classes.resolve("META-INF/mazewall/portal"))
        Files.writeString(root.resolve("fixture.LaunchFixture\$Contract"), "fixture.LaunchFixture\$Dispatcher\n")
        Files.writeString(root.resolve("services.index"), "launch\n")
        Files.createDirectories(root.resolve("services"))
        val manifest =
            PortalServiceManifest(
                PortalServiceId("launch"),
                "fixture.LaunchFixture\$Contract",
                "fixture.LaunchFixture\$Guest",
                "fixture.LaunchFixture\$Dispatcher",
                "schema",
                "launch",
                PortalInstanceMode.STATELESS,
                "policy",
                "artifact",
            )
        Files.writeString(root.resolve("services/launch"), PortalServiceManifestCodec.encode(manifest))
        return "$classpath${java.io.File.pathSeparator}$classes"
    }

    private companion object {
        const val APPROVED = "MAZEWALL_APPROVED_MARKER"
        const val HOST = "MAZEWALL_HOST_ONLY_MARKER"
    }
}
