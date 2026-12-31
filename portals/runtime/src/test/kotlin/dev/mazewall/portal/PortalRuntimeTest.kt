package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.internal.PortalStatefulInvocationGate
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class PortalRuntimeTest {
    @Test
    fun `explicit baseline configuration selects only the strict portal compute profile`() {
        val config = PortalRuntimeConfig.loadBaseline(javaClass.classLoader)
        val launch = config.launchProfiles.getValue("portal-compute").contract()
        assertEquals(mapOf("portal-compute" to PortalWorkerProfile()), config.workerProfiles)
        assertEquals(setOf("portal-compute"), config.requiredLaunchProfiles)
        assertEquals(true, launch.requiresStrictDescriptors)
        assertEquals(PortalRuntimeLimits(), config.limits)
    }

    interface MissingService

    interface OverloadedObjectService {
        fun toString(id: Int): String

        fun hashCode(seed: Int): Int

        fun equals(id: Int): Boolean
    }

    @Test
    fun `fatal stateful call preserves identity and terminal state loss`() {
        val manifest = sampleManifest("worker")
        val gate = PortalStatefulInvocationGate()
        val fatal = AssertionError("fatal invocation")
        val actual = assertThrows(AssertionError::class.java) { gate.invoke(manifest) { throw fatal } }
        check(actual === fatal)
        assertThrows(PortalStateLostException::class.java) { gate.invoke<String>(manifest) { error("must not run") } }
    }

    @Test
    fun `runtime configuration snapshots caller-owned selection collections`() {
        val manifest = sampleManifest("worker")
        val manifests = mutableListOf(manifest)
        val profile = PortalWorkerProfile()
        val profiles = mutableMapOf("restricted" to profile)
        val artifact = PortalWorkerArtifact(Path.of("/tmp/worker.zip"), "a".repeat(64))
        val artifacts = mutableMapOf("worker" to artifact)
        val launch = PortalLaunchProfile.strict()
        val launchProfiles = mutableMapOf("restricted" to launch)
        val requiredLaunchProfiles = mutableSetOf("restricted")
        val config = PortalRuntimeConfig(
            manifests,
            artifacts,
            workerProfiles = profiles,
            launchProfiles = launchProfiles,
            requiredLaunchProfiles = requiredLaunchProfiles,
        )
        manifests.clear()
        profiles["restricted"] = PortalWorkerProfile(maxTasks = 128)
        artifacts["worker"] = artifact.copy(sha256 = "b".repeat(64))
        launchProfiles["restricted"] = PortalLaunchProfile()
        requiredLaunchProfiles.clear()
        assertEquals(listOf(manifest), config.manifests)
        assertEquals(profile, config.profile(manifest))
        assertEquals(artifact, config.workerArtifacts.getValue("worker"))
        assertEquals(launch, config.launchProfile(manifest))
        assertEquals(setOf("restricted"), config.requiredLaunchProfiles)
    }

    @Test
    fun `PortalRuntimeConfig toBuilder preserves fields and resolves per-group nativeLibraries with global fallback`() {
        val validSha = "a".repeat(64)
        val globalNative =
            PortalNativeLibrarySpec
                .builder("com.example.globalmod", Path.of("/tmp/global-adapter.jar"), validSha)
                .addLibrary(PortalNativeLibraryArtifact("libglobal.so", Path.of("/tmp/libglobal.so"), validSha))
                .build()
        val groupNative =
            PortalNativeLibrarySpec
                .builder("com.example.groupmod", Path.of("/tmp/group-adapter.jar"), validSha)
                .addLibrary(PortalNativeLibraryArtifact("libgroup.so", Path.of("/tmp/libgroup.so"), validSha))
                .build()
        val manifestGroupA = sampleManifest("worker").copy(isolationGroup = "group-a")
        val manifestGroupB = sampleManifest("worker").copy(serviceId = PortalServiceId("second"), isolationGroup = "group-b")
        val original =
            PortalRuntimeConfig
                .builder()
                .manifests(listOf(manifestGroupA, manifestGroupB))
                .workerProfiles(mapOf("restricted" to PortalWorkerProfile()))
                .launchProfiles(mapOf("restricted" to PortalLaunchProfile.strict()))
                .requiredLaunchProfiles(setOf("restricted"))
                .nativeLibrary(globalNative)
                .nativeLibrary("group-a", groupNative)
                .build()

        assertEquals(groupNative, original.nativeLibrary(manifestGroupA))
        assertEquals(globalNative, original.nativeLibrary(manifestGroupB))
        assertEquals(mapOf("group-a" to groupNative), original.nativeLibraries)

        val rebuilt =
            original
                .toBuilder()
                .nativeLibraries(mapOf("group-b" to groupNative))
                .nativeLibrary(null)
                .build()
        assertEquals(null, rebuilt.nativeLibrary(manifestGroupA))
        assertEquals(groupNative, rebuilt.nativeLibrary(manifestGroupB))
        assertEquals(original.manifests, rebuilt.manifests)
        assertEquals(original.workerProfiles, rebuilt.workerProfiles)
        assertEquals(original.launchProfiles, rebuilt.launchProfiles)
        assertEquals(original.requiredLaunchProfiles, rebuilt.requiredLaunchProfiles)
        // Original config remains immutable.
        assertEquals(groupNative, original.nativeLibrary(manifestGroupA))
        assertEquals(globalNative, original.nativeLibrary(manifestGroupB))

        assertThrows(IllegalArgumentException::class.java) {
            PortalRuntimeConfig.builder().nativeLibrary("   ", groupNative)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalRuntimeConfig.builder().nativeLibraries(mapOf("" to groupNative)).build()
        }
    }

    @Test
    fun `stateful admission and terminal loss apply across services in the same group`() {
        val gate = PortalStatefulInvocationGate()
        val manifest = sampleManifest("worker")
        val sameGroup = manifest.copy(serviceId = PortalServiceId("second"))
        val otherGroup = sameGroup.copy(isolationGroup = "independent")
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val extraCalls = AtomicInteger()
        Executors.newSingleThreadExecutor().use { worker ->
            try {
                val active = worker.submit {
                    gate.invoke(manifest) {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        throw PortalCallException("ambiguous worker loss", PortalInvocationEvidence.UNKNOWN_COMPLETION)
                    }
                }
                check(entered.await(5, TimeUnit.SECONDS))
                val refused =
                    assertThrows(PortalCallException::class.java) {
                        gate.invoke(sameGroup, Deadline.afterMillis(100L)) { extraCalls.incrementAndGet() }
                    }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, refused.evidence)
                assertEquals(0, extraCalls.get())
                assertEquals("independent", gate.invoke(otherGroup) { "independent" })
                release.countDown()
                assertThrows(java.util.concurrent.ExecutionException::class.java) { active.get(5, TimeUnit.SECONDS) }
                assertThrows(PortalStateLostException::class.java) { gate.invoke(sameGroup) { extraCalls.incrementAndGet() } }
                assertEquals(0, extraCalls.get())
                assertEquals(PortalServiceHealthState.STATE_LOST, gate.health(sameGroup).state)
                assertEquals(PortalServiceHealthState.AVAILABLE, gate.health(otherGroup).state)
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `closed runtime rejects all lookup without starting a worker`() {
        val runtime = PortalRuntime.open(PortalRuntimeConfig(emptyList()))
        runtime.close()
        runtime.close()

        assertThrows(PortalRuntimeClosedException::class.java) {
            runtime.get(MissingService::class.java)
        }
    }

    @Test
    fun `missing generated stub reports not started and leaves the group unacquired`() {
        val manifest = sampleManifest("worker")
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
        )
        PortalRuntime.open(config).use { runtime ->
            val failure = assertThrows(PortalCallException::class.java) {
                runtime.get(MissingService::class.java, manifest.serviceId)
            }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
            val health = runtime.health().single()
            assertEquals(PortalWorkerLifecycleState.NOT_STARTED, health.lastWorkerLifecycle.state)
        }
    }

    @Test
    fun `invocation failures expose completion certainty`() {
        val failure = PortalCallException("queue timeout", PortalInvocationEvidence.NOT_STARTED)

        assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
    }

    @Test
    fun `unknown completion makes a stateful group unavailable`() {
        val manifest = sampleManifest("worker")
        val gate = PortalStatefulInvocationGate()

        assertThrows(PortalCallException::class.java) {
            gate.invoke(manifest) {
                throw PortalCallException("worker disappeared", PortalInvocationEvidence.UNKNOWN_COMPLETION)
            }
        }

        assertThrows(PortalStateLostException::class.java) { gate.invoke<String>(manifest) { error("must not run") } }
        assertEquals(PortalServiceHealthState.STATE_LOST, gate.health(manifest).state)
    }

    @Test
    fun `artifact resolver rejects a missing declared artifact`() {
        val manifest =
            PortalServiceManifest(
                serviceId = PortalServiceId("missing"),
                contractName = MissingService::class.java.name,
                implementationName = "fixture.MissingServiceImpl",
                dispatcherName = "fixture.MissingServicePortalDispatcher",
                schemaId = "schema",
                isolationGroup = "missing",
                instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
                policyProfile = "restricted",
                workerArtifact = "/definitely/not/a/portal-worker.jar",
            )

        assertThrows(PortalWorkerArtifactUnavailableException::class.java) {
            PortalRuntimeConfig(listOf(manifest)).workerClasspath(manifest)
        }
    }

    @Test
    fun `artifact resolver launches only jars materialized from the verified worker bundle`() {
        val bundle = Files.createTempFile("portal-worker", ".zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            zip.putNextEntry(ZipEntry("lib/worker.jar"))
            zip.write(byteArrayOf(1, 2, 3))
            zip.closeEntry()
        }
        val manifest = sampleManifest("worker")
        val config =
            PortalRuntimeConfig(
                manifests = listOf(manifest),
                workerArtifacts = mapOf("worker" to PortalWorkerArtifact(bundle, sha256(bundle))),
                workerBundleCache = Files.createTempDirectory("portal-cache"),
            )

        val classpath = config.workerClasspath(manifest)

        kotlin.test.assertEquals(
            "worker.jar",
            java.nio.file.Path
                .of(classpath)
                .fileName
                .toString(),
            classpath,
        )
        kotlin.test.assertTrue(
            Files.isRegularFile(
                java.nio.file.Path
                    .of(classpath),
            ),
        )
    }

    @Test
    fun `artifact resolver keys cached bundles by both artifact digest and schema`() {
        val bundle = Files.createTempFile("portal-worker", ".zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            zip.putNextEntry(ZipEntry("lib/worker.jar"))
            zip.write(byteArrayOf(1))
            zip.closeEntry()
        }
        val artifact = PortalWorkerArtifact(bundle, sha256(bundle))
        val cache = Files.createTempDirectory("portal-cache")
        val first = sampleManifest("worker")
        val second = first.copy(schemaId = "changed-schema")
        val config = PortalRuntimeConfig(listOf(first, second), mapOf("worker" to artifact), cache)

        val firstJar = java.nio.file.Path
            .of(config.workerClasspath(first))
        val secondJar = java.nio.file.Path
            .of(config.workerClasspath(second))

        assertNotEquals(firstJar.parent.parent, secondJar.parent.parent)
    }

    @Test
    fun `proxy dispatches Object-name overloads while retaining local Object identity`() {
        val manifest =
            sampleManifest("worker").copy(
                serviceId = PortalServiceId("overload"),
                contractName = OverloadedObjectService::class.java.name,
            )
        val runtime =
            PortalRuntime.open(
                PortalRuntimeConfig(
                    manifests = listOf(manifest),
                    workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
                ),
            )
        try {
            val calls = AtomicInteger(0)
            val delegate =
                object : OverloadedObjectService {
                    override fun toString(id: Int): String {
                        calls.incrementAndGet()
                        return "remote-$id"
                    }

                    override fun hashCode(seed: Int): Int {
                        calls.incrementAndGet()
                        return seed + 1
                    }

                    override fun equals(id: Int): Boolean {
                        calls.incrementAndGet()
                        return id == 7
                    }
                }

            val proxy = runtime.createServiceProxy(OverloadedObjectService::class.java, manifest, delegate)

            assertEquals("PortalProxy(overload)", proxy.toString())
            assertEquals(System.identityHashCode(proxy), proxy.hashCode())
            assertEquals(true, proxy.equals(proxy))
            assertEquals(false, proxy.equals("other"))
            assertEquals(0, calls.get())

            assertEquals("remote-7", proxy.toString(7))
            assertEquals(8, proxy.hashCode(7))
            assertEquals(true, proxy.equals(7))
            assertEquals(false, proxy.equals(8))
            assertEquals(4, calls.get())

            runtime.close()
            assertThrows(PortalRuntimeClosedException::class.java) { proxy.toString(7) }
            assertThrows(PortalRuntimeClosedException::class.java) { proxy.hashCode(7) }
            assertThrows(PortalRuntimeClosedException::class.java) { proxy.equals(7) }
            assertEquals(4, calls.get())
        } finally {
            runtime.close()
        }
    }

    @Test
    fun `stateful proxy distinguishes business and dto exceptions from malformed wire replies`() {
        val manifest =
            sampleManifest("worker").copy(
                serviceId = PortalServiceId("stateful-echo"),
                contractName = StatefulEchoService::class.java.name,
            )
        val runtime =
            PortalRuntime.open(
                PortalRuntimeConfig(
                    manifests = listOf(manifest),
                    workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
                ),
            )
        try {
            val dtoError = IllegalArgumentException("rejected by dto")
            val calls = AtomicInteger(0)
            val delegate =
                object : StatefulEchoService {
                    override fun call(mode: String): String {
                        calls.incrementAndGet()
                        return when (mode) {
                            "business" -> throw PortalRemoteCallException("fixture.Invalid", "bad input")
                            "dto" -> throw dtoError
                            "malformed" -> throw PortalMalformedPayloadException("trailing bytes", "test.call.return")
                            else -> "ok-$mode"
                        }
                    }
                }
            val proxy = runtime.createServiceProxy(StatefulEchoService::class.java, manifest, delegate)

            assertEquals("ok-first", proxy.call("first"))
            val business = assertThrows(PortalRemoteCallException::class.java) { proxy.call("business") }
            assertEquals(PortalInvocationEvidence.COMPLETED, business.evidence)
            val actualDtoError = assertThrows(IllegalArgumentException::class.java) { proxy.call("dto") }
            check(actualDtoError === dtoError)
            assertEquals("ok-after-errors", proxy.call("after-errors"))
            assertEquals(PortalServiceHealthState.AVAILABLE, runtime.health().single().state)

            assertThrows(PortalMalformedPayloadException::class.java) { proxy.call("malformed") }
            assertEquals(PortalServiceHealthState.STATE_LOST, runtime.health().single().state)
            assertEquals(5, calls.get())
            assertThrows(PortalStateLostException::class.java) { proxy.call("after-lost") }
            assertEquals(5, calls.get())
        } finally {
            runtime.close()
        }
    }

    private interface StatefulEchoService {
        fun call(mode: String): String
    }

    private fun sampleManifest(artifact: String): PortalServiceManifest =
        PortalServiceManifest(
            serviceId = PortalServiceId("missing"),
            contractName = MissingService::class.java.name,
            implementationName = "fixture.MissingServiceImpl",
            dispatcherName = "fixture.MissingServicePortalDispatcher",
            schemaId = "schema",
            isolationGroup = "missing",
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            policyProfile = "restricted",
            workerArtifact = artifact,
        )

    private fun sha256(file: java.nio.file.Path): String = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)).joinToString("") { "%02x".format(it) }
}
