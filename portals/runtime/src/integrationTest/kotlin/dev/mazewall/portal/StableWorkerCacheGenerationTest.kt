package dev.mazewall.portal

import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalPeerClosedException
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class StableWorkerCacheGenerationTest {
    @TempDir var directory: Path? = null

    @Test
    fun `warm up rejects a changed configured bundle before launch preparation`() {
        val directory = requireNotNull(directory) { "JUnit must initialize the temporary directory" }
        val preparations = AtomicInteger()
        val profile = PortalLaunchProfile(preparation = { preparations.incrementAndGet() })
        val fixture = validatedReplyBrokerFixture(directory, launchProfiles = mapOf("restricted" to profile))
        val artifact = fixture.config.workerArtifacts.getValue(fixture.manifest.workerArtifact)
        Files.write(artifact.path, byteArrayOf(0), StandardOpenOption.APPEND)

        PortalRuntime.open(fixture.config).use { runtime ->
            val failure = assertThrows(PortalWorkerStartupException::class.java) {
                runtime.warmUp(listOf(fixture.manifest.serviceId.value))
            }
            assertInstanceOf(PortalWorkerArtifactUnavailableException::class.java, failure.cause)
            assertEquals(0, preparations.get())
            val health = runtime.health().single()
            assertTrue(health.workerPids.isEmpty())
        }
    }

    @Test
    fun `stable replacement implementation with identical real service metadata rejects before launch`() {
        val directory = requireNotNull(directory) { "JUnit must initialize the temporary directory" }
        val manifest = PortalServiceManifest(
            PortalServiceId("owned-echo"),
            OwnedEchoService::class.java.name,
            "fixture.OwnedEchoImpl",
            "fixture.OwnedEchoPortalDispatcher",
            "builtin-echo-fixture",
            "owned-echo",
            PortalInstanceMode.STATELESS,
            "restricted",
            "worker",
        )
        val original = ownedEchoWorkerFixture(Files.createDirectory(directory.resolve("original")), manifest)
        val replacement = ownedEchoWorkerFixture(Files.createDirectory(directory.resolve("replacement")), manifest, "\"replacement implementation\"")
        assertFalse(Files.readAllBytes(original).contentEquals(Files.readAllBytes(replacement)))
        val bundle = directory.resolve("worker.zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            (System.getProperty("dev.mazewall.portal.worker.classpath").split(java.io.File.pathSeparator).map(Path::of) + listOf(original)).forEachIndexed { index, path ->
                zip.putNextEntry(ZipEntry("lib/$index-${path.fileName}"))
                Files.copy(path, zip)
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
        val artifact = PortalWorkerArtifact(bundle, digest)
        val first = WorkerBundleMaterializer.materialize(artifact, directory.resolve("cache"))
        val cp = first.classpath.joinToString(java.io.File.pathSeparator)
        assertEquals(listOf(manifest), PortalWorkerGeneration.readManifests(cp))
        WorkerBundleMaterializer.verifyLaunch(artifact, cp, PortalMeasurementBudget())

        ProcessBroker(workerClasspath = cp, workerLaunch = PortalWorkerLaunch(listOf(manifest), artifact)).use { broker ->
            broker.start()
            assertEquals("verified worker", broker.echo("verified worker"))
        }
        val differentSchema = manifest.copy(schemaId = "different-wire-schema")
        ProcessBroker(workerClasspath = cp, workerLaunch = PortalWorkerLaunch(listOf(differentSchema), artifact)).use { broker ->
            val failure = assertThrows(PortalWorkerStartupException::class.java) { broker.start() }
            assertInstanceOf(PortalPeerClosedException::class.java, failure.cause)
            assertEquals(0, broker.trackedWorkers())
            assertEquals(0, broker.provisionalWorkers())
            assertEquals(dev.mazewall.enforcer.api.execution.ExecutionGeneration.Unavailable, broker.diagnostics().generation)
        }

        val cachedImplementation = first.classpath.single { it.fileName.toString().endsWith("owned-echo-fixture.jar") }
        Files.copy(replacement, cachedImplementation, StandardCopyOption.REPLACE_EXISTING)
        assertEquals(listOf(manifest), PortalWorkerGeneration.readManifests(cp), "valid service metadata and schema are unchanged")
        assertEquals(digest, Files.readString(first.directory.resolve(".mazewall-worker-bundle")))
        val launches = AtomicInteger()
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: dev.mazewall.platform.process.JvmLaunchPreparation,
            ): Process {
                launches.incrementAndGet()
                error("stable cache replacement must reject before child acquisition")
            }
        }
        ProcessBroker(launcher = launcher, workerClasspath = cp, workerLaunch = PortalWorkerLaunch(listOf(manifest), artifact)).use { broker ->
            assertThrows(IllegalArgumentException::class.java) { broker.start() }
            assertEquals(0, launches.get())
            assertEquals(0, broker.trackedWorkers())
        }
        assertEquals(
            digest,
            java.util.HexFormat
            .of()
            .formatHex(
                java.security.MessageDigest
                .getInstance("SHA-256")
                .digest(Files.readAllBytes(bundle)),
            ),
                    "configured original ZIP remains unchanged",
        )
    }
}
