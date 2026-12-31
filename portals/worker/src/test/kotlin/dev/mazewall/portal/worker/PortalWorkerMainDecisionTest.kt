package dev.mazewall.portal.worker

import dev.mazewall.enforcer.api.InstallationProgress
import dev.mazewall.enforcer.api.InstallationReceipt
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import dev.mazewall.portal.spi.PortalLaunchContract
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.RawPortalProtocol
import dev.mazewall.portal.spi.openGrantedRead
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.Adler32
import javax.tools.ToolProvider
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PortalWorkerMainDecisionTest {
    private val sampleSession = "0123456789abcdef0123456789abcdef"
    private val sampleLaunchContract =
        dev.mazewall.portal.spi.PortalLaunchContract.fromArgument(
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                "format=2\npreparation=inherited\nstdio=jdk-pipes\nfds=no-startup-transfer\n".toByteArray(Charsets.US_ASCII),
            ),
        )
    private val sampleLaunchArg = sampleLaunchContract.argument()
    private val sampleLaunch = sampleLaunchContract.identity
    private val sampleGeneration = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
    private val sampleGenerationString = "${sampleGeneration.inputs}:${sampleGeneration.manifests}:${sampleGeneration.runtime}"
    private val sampleIsolatedId = UUID.fromString("12345678-1234-1234-1234-123456789abc")

    @Test
    fun `parseWorkerLaunchPlan returns MissingSocket for empty args and rejects complete-profile`() {
        assertEquals(PortalWorkerMain.WorkerLaunchDecision.MissingSocket, PortalWorkerMain.parseWorkerLaunchPlan(emptyArray()))

        val failure = assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.parseWorkerLaunchPlan(arrayOf("/sock", PortalWorkerArgs.COMPLETE_PROFILE, "p.json"))
        }
        assertTrue(failure.message.orEmpty().contains("runPortalProfileDiagnostics"))
    }

    @Test
    fun `parseWorkerLaunchPlan validates standalone and parent startup arguments and properties`() {
        val standalone =
            assertIs<PortalWorkerMain.WorkerLaunchDecision.Ready>(
                PortalWorkerMain.parseWorkerLaunchPlan(
                    args = arrayOf("/sock", PortalWorkerArgs.WORKER_GROUP, "grp", PortalWorkerArgs.AUDIT_CANARY, "/tmp/canary"),
                    property = { key -> if (key == "dev.mazewall.portal.worker.idleTimeoutMs") "1234" else null },
                ),
            ).plan
        assertEquals("/sock", standalone.socketPath)
        assertEquals(PortalWorkerMain.PreExecMode.Disabled, standalone.preExec)
        assertEquals(1234L, standalone.idleTimeoutMs)
        assertNull(standalone.parentSession)
        assertEquals("grp", standalone.group)
        assertEquals(Path.of("/tmp/canary"), standalone.auditCanary)

        val validParent =
            assertIs<PortalWorkerMain.WorkerLaunchDecision.Ready>(
                PortalWorkerMain.parseWorkerLaunchPlan(
                    args = arrayOf(
                        "/sock",
                        PortalWorkerArgs.PARENT_SESSION,
                        sampleSession,
                        PortalWorkerArgs.PARENT_TIMEOUT_MS,
                        "5000",
                        PortalWorkerArgs.LAUNCH_CONTRACT,
                        sampleLaunch,
                        PortalWorkerArgs.REQUIRE_CGROUP,
                        PortalWorkerArgs.ISOLATED_LAUNCH_ID,
                        sampleIsolatedId.toString(),
                        PortalWorkerArgs.WORKER_GROUP,
                        "digest",
                        PortalWorkerArgs.WORKER_BUNDLE,
                        "/tmp/bundle.zip",
                        PortalWorkerArgs.WORKER_GENERATION,
                        sampleGenerationString,
                    ),
                ),
            ).plan
        assertEquals(sampleSession, validParent.parentSession)
        assertEquals(5000L, validParent.parentTimeoutMs)
        assertEquals(sampleLaunch, validParent.launchContractArg)
        assertTrue(validParent.requireCgroup)
        assertEquals(sampleIsolatedId, validParent.isolatedLaunchId)
        assertEquals("digest", validParent.group)
        assertEquals(Path.of("/tmp/bundle.zip"), validParent.bundle)
        assertEquals(sampleGenerationString, validParent.expectedGeneration)

        val badCases = listOf(
            arrayOf("/sock", PortalWorkerArgs.PARENT_SESSION),
            arrayOf("/sock", PortalWorkerArgs.PARENT_SESSION, sampleSession, PortalWorkerArgs.PARENT_SESSION, sampleSession),
            arrayOf("/sock", PortalWorkerArgs.PARENT_SESSION, sampleSession),
            arrayOf("/sock", PortalWorkerArgs.PARENT_SESSION, sampleSession, PortalWorkerArgs.PARENT_TIMEOUT_MS, "nope"),
            arrayOf("/sock", PortalWorkerArgs.PARENT_SESSION, sampleSession, PortalWorkerArgs.PARENT_TIMEOUT_MS, "0"),
            arrayOf("/sock", PortalWorkerArgs.PARENT_SESSION, sampleSession, PortalWorkerArgs.PARENT_TIMEOUT_MS, "100"),
            arrayOf(
                "/sock",
                PortalWorkerArgs.PARENT_SESSION,
                sampleSession,
                PortalWorkerArgs.PARENT_TIMEOUT_MS,
                "100",
                PortalWorkerArgs.LAUNCH_CONTRACT,
                sampleLaunch,
            ),
            arrayOf(
                "/sock",
                PortalWorkerArgs.PARENT_SESSION,
                sampleSession,
                PortalWorkerArgs.PARENT_TIMEOUT_MS,
                "100",
                PortalWorkerArgs.LAUNCH_CONTRACT,
                sampleLaunch,
                PortalWorkerArgs.WORKER_GENERATION,
                sampleGenerationString,
                PortalWorkerArgs.WORKER_GROUP,
                "",
            ),
            arrayOf(
                "/sock",
                PortalWorkerArgs.PARENT_SESSION,
                sampleSession,
                PortalWorkerArgs.PARENT_TIMEOUT_MS,
                "100",
                PortalWorkerArgs.LAUNCH_CONTRACT,
                sampleLaunch,
                PortalWorkerArgs.WORKER_GENERATION,
                sampleGenerationString,
                PortalWorkerArgs.WORKER_GROUP,
                "a",
                PortalWorkerArgs.WORKER_GROUP,
                "b",
            ),
            arrayOf(
                "/sock",
                PortalWorkerArgs.PARENT_SESSION,
                sampleSession,
                PortalWorkerArgs.PARENT_TIMEOUT_MS,
                "100",
                PortalWorkerArgs.LAUNCH_CONTRACT,
                sampleLaunch,
                PortalWorkerArgs.WORKER_GENERATION,
                sampleGenerationString,
                PortalWorkerArgs.WORKER_BUNDLE,
                "/a",
                PortalWorkerArgs.WORKER_BUNDLE,
                "/b",
            ),
            arrayOf(
                "/sock",
                PortalWorkerArgs.PARENT_SESSION,
                sampleSession,
                PortalWorkerArgs.PARENT_TIMEOUT_MS,
                "100",
                PortalWorkerArgs.LAUNCH_CONTRACT,
                sampleLaunch,
                PortalWorkerArgs.WORKER_GENERATION,
                sampleGenerationString,
                PortalWorkerArgs.WORKER_BUNDLE,
            ),
        )
        badCases.forEach { badArgs ->
            assertFailsWith<IllegalArgumentException>(badArgs.joinToString(" ")) {
                PortalWorkerMain.parseWorkerLaunchPlan(badArgs)
            }
        }
    }

    @Test
    fun `verifyWorkerGeneration accepts exact match and rejects mismatch`() {
        PortalWorkerMain.verifyWorkerGeneration(sampleGenerationString, sampleGeneration)
        val failure = assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.verifyWorkerGeneration("wrong", sampleGeneration)
        }
        assertTrue(failure.message.orEmpty().contains("do not match"))
    }

    @Test
    fun `createWorkerDispatcher supports rawConfig and Checksum and Sleep builtins`(
        @TempDir dir: Path,
    ) {
        val handlerJar =
            compileHandlerJar(
                dir,
                "echo-handler.jar",
                mapOf(
                    "test.handlers.MainEchoHandler" to
                        """
                        package test.handlers;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.util.List;
                        public class MainEchoHandler implements RawPortalHandler {
                            @Override
                            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                                return payload;
                            }
                        }
                        """.trimIndent(),
                ),
            )
        var capturedHandle: RawPortalDispatcherHandle? = null
        val rawDispatcher = PortalWorkerMain.createWorkerDispatcher(
            rawConfig = RawPortalWorkerConfig("test.handlers.MainEchoHandler", listOf(handlerJar)),
            group = null,
            auditCanary = null,
            maxResponseBytes = 4096,
            onRawHandle = { capturedHandle = it },
        )
        try {
            assertNotNull(capturedHandle)
            val request = RawPortalProtocol.encodeRequest("echo", byteArrayOf(7, 8, 9), 4096)
            val response = rawDispatcher.dispatch(PortalInternalMethods.RAW_INVOKE, request, emptyList())
            assertContentEquals(byteArrayOf(7, 8, 9), response)
        } finally {
            capturedHandle?.closeable?.close()
        }

        val builtinDispatcher = PortalWorkerMain.createWorkerDispatcher(
            rawConfig = null,
            group = null,
            auditCanary = null,
            maxResponseBytes = 4096,
            onRawHandle = {},
        )
        val content = "portal-checksum-data".toByteArray(Charsets.UTF_8)
        Files.write(dir.resolve("data.bin"), content)
        val expectedChecksum = Adler32().apply { update(content) }.value.toInt()
        openGrantedRead(dir, "data.bin").use { fd ->
            val reply = builtinDispatcher.dispatch(PortalMethod.Checksum, ByteArray(0), listOf(fd))
            assertEquals(expectedChecksum, ByteBuffer.wrap(reply).order(ByteOrder.BIG_ENDIAN).int)
        }
        val sleepPayload = ByteBuffer
            .allocate(4)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(0)
            .array()
        assertContentEquals(ByteArray(0), builtinDispatcher.dispatch(PortalMethod.Sleep, sleepPayload, emptyList()))
    }

    @Test
    fun `runWorker rejects receipt with failure and enforces required signal isolation`() {
        val explicitFailure = IllegalStateException("containment boom")
        val failedReceipt =
            InstallationReceipt(
                installed = false,
                processWide = true,
                requestedPolicy = PolicyDefinition<PolicyScope.ProcessWideSafe>(),
                landlockApplied = false,
                progress = InstallationProgress(false, false, false),
                failure = explicitFailure,
            )
        var closed = false
        val transport = object : PortalWorkerTransport {
            override fun receive(): PortalWorkerReceive = PortalWorkerReceive.PeerClosed

            override fun send(frame: PortalFrame) = Unit

            override fun retire() {
                closed = true
            }
        }
        val actual = assertFailsWith<IllegalStateException> {
            PortalWorkerMain.runWorker(
                transport = transport,
                installContainment = { failedReceipt },
                createDispatcher = { error("must not create dispatcher") },
                publishReady = { error("must not publish ready") },
            )
        }
        assertSame(explicitFailure, actual)
        assertTrue(closed)

        val policy = PolicyDefinition<PolicyScope.ProcessWideSafe>()
        val noSignalScope =
            InstallationReceipt(
                processWide = true,
                requestedPolicy = policy,
                landlockApplied = true,
                progress = InstallationProgress(true, true, true),
            )
        closed = false
        assertFailsWith<IllegalStateException> {
            PortalWorkerMain.runWorker(
                transport = transport,
                installContainment = { noSignalScope },
                createDispatcher = { error("must not create dispatcher") },
                publishReady = { error("must not publish ready") },
                requiredPolicy = { policy },
                requireLandlockSignalScope = true,
            )
        }
        assertTrue(closed)
    }

    @Test
    fun `authorizeRequiredStartup handles absent standard and isolated parent handshakes`() {
        val fakeChannel = FakeStartupChannel(PortalParentAuthorization(sampleSession, 4242L, sampleLaunch, "none").frame())
        assertNull(
            PortalWorkerMain.authorizeRequiredStartup(
                args = arrayOf("/sock"),
                group = null,
                channel = fakeChannel,
                maxOpenFiles = null,
                preExecLandlock = false,
                rawConfig = null,
            ),
        )

        var pendingPublished = false
        var launchedChecked = false
        val standardStartup =
            assertNotNull(
                PortalWorkerMain.authorizeRequiredStartup(
                    args = arrayOf(
                        "/sock",
                        PortalWorkerArgs.PARENT_SESSION,
                        sampleSession,
                        PortalWorkerArgs.PARENT_TIMEOUT_MS,
                        "5000",
                        PortalWorkerArgs.LAUNCH_CONTRACT,
                        sampleLaunchArg,
                        PortalWorkerArgs.WORKER_GENERATION,
                        sampleGenerationString,
                    ),
                    group = null,
                    channel = fakeChannel,
                    maxOpenFiles = null,
                    preExecLandlock = false,
                    rawConfig = null,
                    hooks =
                        PortalWorkerMain.StartupHooks(
                            publishPending = { pendingPublished = true },
                            currentPid = { 4242L },
                            checkLaunch = { _, _, _ -> launchedChecked = true },
                            measureResources = { _, _, _, _ -> "none" },
                            captureGeneration = { _, _, _ -> sampleGeneration },
                        ),
                ),
            )
        assertTrue(pendingPublished)
        assertTrue(launchedChecked)
        assertTrue(fakeChannel.boundsConfigured)
        assertTrue(fakeChannel.descriptorsChecked)
        assertEquals(1, fakeChannel.sentFrames.size)
        assertEquals(sampleGeneration, standardStartup.generation)
        assertNull(standardStartup.isolatedLaunch)

        val isolatedIdentity = PortalIsolatedLaunchIdentity(sampleIsolatedId, 1L)
        val isolatedChannel =
            FakeStartupChannel(
                PortalParentAuthorization(sampleSession, 4242L, sampleLaunch, "none", isolatedLaunch = isolatedIdentity).frame(),
            )
        val isolatedStartup =
            assertNotNull(
                PortalWorkerMain.authorizeRequiredStartup(
                    args = arrayOf(
                        "/sock",
                        PortalWorkerArgs.PARENT_SESSION,
                        sampleSession,
                        PortalWorkerArgs.PARENT_TIMEOUT_MS,
                        "5000",
                        PortalWorkerArgs.LAUNCH_CONTRACT,
                        sampleLaunchArg,
                        PortalWorkerArgs.ISOLATED_LAUNCH_ID,
                        sampleIsolatedId.toString(),
                        PortalWorkerArgs.WORKER_GENERATION,
                        sampleGenerationString,
                    ),
                    group = null,
                    channel = isolatedChannel,
                    maxOpenFiles = null,
                    preExecLandlock = true,
                    rawConfig = null,
                    hooks =
                        PortalWorkerMain.StartupHooks(
                            publishPending = {},
                            currentPid = { 4242L },
                            checkLaunch = { _, _, _ -> },
                            measureResources = { _, _, _, _ -> "none" },
                            captureGeneration = { _, _, _ -> sampleGeneration },
                        ),
                ),
            )
        assertFalse(isolatedChannel.descriptorsChecked)
        assertEquals(isolatedIdentity, isolatedStartup.isolatedLaunch)

        val plan =
            (
                PortalWorkerMain.parseWorkerLaunchPlan(
                    arrayOf(
                        "/sock",
                        dev.mazewall.portal.spi.PortalOpenFileLimit.ARGUMENT,
                        "128",
                        PortalWorkerArgs.PARENT_SESSION,
                        sampleSession,
                        PortalWorkerArgs.PARENT_TIMEOUT_MS,
                        "5000",
                        PortalWorkerArgs.LAUNCH_CONTRACT,
                        sampleLaunchArg,
                        PortalWorkerArgs.WORKER_GENERATION,
                        sampleGenerationString,
                    ),
                ) as PortalWorkerMain.WorkerLaunchDecision.Ready
            ).plan
        assertEquals(128, plan.maxOpenFiles)
        val absentChannel = FakeStartupChannel(PortalParentAuthorization(sampleSession, 4242L, sampleLaunch, "none").frame())
        assertNull(PortalWorkerMain.authorizeRequiredStartup(plan.copy(parentSession = null), absentChannel, preExecLandlock = false))
        assertEquals(0, absentChannel.sentFrames.size)

        val planChannel = FakeStartupChannel(PortalParentAuthorization(sampleSession, 4242L, sampleLaunch, "none").frame())
        val planStartup =
            assertNotNull(
                PortalWorkerMain.authorizeRequiredStartup(
                    plan = plan,
                    channel = planChannel,
                    preExecLandlock = false,
                    hooks =
                        PortalWorkerMain.StartupHooks(
                            publishPending = {},
                            currentPid = { 4242L },
                            checkLaunch = { _, _, _ -> },
                            measureResources = { _, _, _, _ -> "none" },
                            capturePlanGeneration = { sampleGeneration },
                        ),
                ),
            )
        assertEquals(1, planChannel.sentFrames.size)
        assertEquals(sampleGeneration, planStartup.generation)

        val rawConfig = RawPortalWorkerConfig("test.handlers.MainEchoHandler", emptyList())
        val planRawCaptured =
            PortalWorkerMain.captureRequiredGenerationForPlan(
                plan = plan.copy(rawConfig = rawConfig),
                captureRaw = { _, cfg, _ ->
                    assertEquals(rawConfig, cfg)
                    sampleGeneration
                },
            )
        assertEquals(sampleGeneration, planRawCaptured)
    }

    @Test
    fun `captureRequiredGeneration covers rawConfig group filtering bundle and mismatch`() {
        val rawConfig = RawPortalWorkerConfig("test.handlers.MainEchoHandler", emptyList())
        val rawCaptured =
            PortalWorkerMain.captureRequiredGeneration(
                args = arrayOf("/sock", PortalWorkerArgs.WORKER_GENERATION, sampleGenerationString),
                group = null,
                rawConfig = rawConfig,
                captureRaw = { _, cfg, _ ->
                    assertSame(rawConfig, cfg)
                    sampleGeneration
                },
            )
        assertEquals(sampleGeneration, rawCaptured)

        val manifest =
            PortalServiceManifest(
                PortalServiceId("svc"),
                "pkg.Svc",
                "pkg.SvcImpl",
                "pkg.SvcDispatcher",
                "artifact",
                "digest",
                PortalInstanceMode.STATELESS,
                "policy",
                "worker",
            )
        val captured =
            PortalWorkerMain.captureRequiredGeneration(
                args = arrayOf(
                    "/sock",
                    PortalWorkerArgs.WORKER_GROUP,
                    "digest",
                    PortalWorkerArgs.WORKER_BUNDLE,
                    "/tmp/worker.zip",
                    PortalWorkerArgs.WORKER_GENERATION,
                    sampleGenerationString,
                ),
                group = "digest",
                rawConfig = null,
                loadManifests = { listOf(manifest) },
                captureStandard = { _, bundle, manifests ->
                    assertEquals(Path.of("/tmp/worker.zip"), bundle)
                    assertEquals(listOf(manifest), manifests)
                    sampleGeneration
                },
            )
        assertEquals(sampleGeneration, captured)

        assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.captureRequiredGeneration(
                args = arrayOf("/sock", PortalWorkerArgs.WORKER_GROUP, "missing", PortalWorkerArgs.WORKER_GENERATION, sampleGenerationString),
                group = "missing",
                rawConfig = null,
                loadManifests = { listOf(manifest) },
                captureStandard = { _, _, _ -> sampleGeneration },
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.captureRequiredGeneration(
                args = arrayOf("/sock", PortalWorkerArgs.WORKER_GENERATION, "mismatch"),
                group = null,
                rawConfig = rawConfig,
                captureRaw = { _, _, _ -> sampleGeneration },
            )
        }
    }

    private class FakeStartupChannel(
        private val response: PortalFrame,
    ) : PortalWorkerMain.WorkerStartupChannel {
        var boundsConfigured: Boolean = false
        var descriptorsChecked: Boolean = false
        val sentFrames: MutableList<PortalFrame> = mutableListOf()

        override fun receiveControl(deadline: Deadline): PortalFrame = response

        override fun configureTransportBounds(
            sendPayloadLimit: Int,
            receivePayloadLimit: Int,
            capabilityLimit: Int,
        ) {
            boundsConfigured = true
        }

        override fun checkStartupDescriptors(launch: PortalLaunchContract) {
            descriptorsChecked = true
        }

        override fun sendControl(
            frame: PortalFrame,
            deadline: Deadline,
        ) {
            sentFrames += frame
        }
    }

    private fun compileHandlerJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqcn, code) ->
                val rel = fqcn.replace('.', '/') + ".java"
                val file = srcDir.resolve(rel)
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val compilationUnits = fm.getJavaFileObjectsFromPaths(srcFiles)
            val options = listOf("-d", outDir.toString(), "-classpath", System.getProperty("java.class.path"))
            val ok = compiler.getTask(null, fm, null, options, null, compilationUnits).call()
            assertTrue(ok, "javac failed for $jarName")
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
        Files.setPosixFilePermissions(jarPath, PosixFilePermissions.fromString("rw-r--r--"))
        return jarPath
    }
}
