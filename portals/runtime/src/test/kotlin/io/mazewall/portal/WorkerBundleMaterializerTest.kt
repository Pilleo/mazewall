package io.mazewall.portal

import io.mazewall.enforcer.api.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.native.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class WorkerBundleMaterializerTest {
    @TempDir
    lateinit var root: Path

    @Test
    fun `refuses a cache root that cannot be represented in a worker classpath`() {
        val artifact = zipOf("lib/worker with spaces.jar" to byteArrayOf(1))
        val cache = root.resolve("cache:extra")
        val failure = assertThrows(IllegalArgumentException::class.java) {
            WorkerBundleMaterializer.materialize(PortalWorkerArtifact(artifact, sha256(artifact)), cache)
        }

        assertTrue(failure.message.orEmpty().contains("classpath separator"), failure.message)
        assertTrue(Files.notExists(cache))
    }

    @Test
    fun `refuses a bundled library that cannot be represented in a worker classpath`() {
        val artifact = zipOf("lib/worker:extra.jar" to byteArrayOf(1))
        val cache = root.resolve("cache with spaces")
        val failure = assertThrows(IllegalArgumentException::class.java) {
            WorkerBundleMaterializer.materialize(PortalWorkerArtifact(artifact, sha256(artifact)), cache)
        }

        assertTrue(failure.message.orEmpty().contains("classpath separator"), failure.message)
        Files.list(cache).use { assertTrue(it.findAny().isEmpty) }
    }

    @Test
    fun `stable replaced missing and extra cache jars cannot be blessed by unchanged archive`() {
        for (mutation in listOf("replace", "missing", "extra")) {
            val source = zipOf("lib/worker.jar" to byteArrayOf(1, 2, 3), "metadata.txt" to "unchanged schema".toByteArray())
            val artifact = PortalWorkerArtifact(source, sha256(source))
            val cache = Files.createTempDirectory("portal-integrity")
            val first = WorkerBundleMaterializer.materialize(artifact, cache)
            val jar = first.classpath.single()
            when (mutation) {
                "replace" -> Files.write(jar, byteArrayOf(4, 5, 6))
                "missing" -> Files.delete(jar)
                "extra" -> Files.write(jar.parent.resolve("extra.jar"), byteArrayOf(7))
            }
            assertThrows(IllegalArgumentException::class.java, { WorkerBundleMaterializer.materialize(artifact, cache) }, mutation)
            assertThrows(IllegalArgumentException::class.java, {
                WorkerBundleMaterializer.verifyLaunch(artifact, first.classpath.joinToString(java.io.File.pathSeparator), PortalMeasurementBudget())
            }, "pre-generation $mutation")
            assertTrue(Files.readString(first.directory.resolve("metadata.txt")) == "unchanged schema")
            assertTrue(sha256(source) == artifact.sha256)
        }
    }

    @Test
    fun `rejects an artifact whose digest does not match`() {
        val artifact = Files.createTempFile("portal-worker", ".jar")
        Files.writeString(artifact, "not a worker bundle")

        assertThrows(PortalWorkerArtifactUnavailableException::class.java) {
            WorkerBundleMaterializer.materialize(
                PortalWorkerArtifact(artifact, "00".repeat(32)),
                Files.createTempDirectory("portal-cache"),
            )
        }
    }

    @Test
    fun `publishes a verified bundle only after extraction completes`() {
        val artifact = zipOf("lib/worker with spaces.jar" to byteArrayOf(1, 2, 3))
        val cache = root.resolve("cache with spaces")

        val materialized = WorkerBundleMaterializer.materialize(PortalWorkerArtifact(artifact, sha256(artifact)), cache)

        val jar = materialized.directory.resolve("lib/worker with spaces.jar")
        assertTrue(Files.isRegularFile(jar))
        assertTrue(Files.readAllBytes(jar).contentEquals(byteArrayOf(1, 2, 3)))
        assertTrue(
            materialized.classpath
            .single()
            .fileName
            .toString() == "worker with spaces.jar",
        )
    }

    @Test
    fun `bundle without worker libraries leaves only the previous verified cache entry`() {
        val valid = zipOf("lib/worker.jar" to byteArrayOf(1))
        val artifact = PortalWorkerArtifact(valid, sha256(valid))
        val cache = root.resolve("cache")
        val previous = WorkerBundleMaterializer.materialize(artifact, cache)
        val invalid = zipOf("metadata.txt" to byteArrayOf(2))

        val failure = assertThrows(IllegalArgumentException::class.java) {
            WorkerBundleMaterializer.materialize(PortalWorkerArtifact(invalid, sha256(invalid)), cache)
        }

        assertTrue(failure.message.orEmpty().contains("lib directory"), failure.message)
        assertTrue(Files.list(cache).use { it.toList() } == listOf(previous.directory))
        assertTrue(WorkerBundleMaterializer.materialize(artifact, cache) == previous)
    }

    @Test
    fun `rejects bundles with too many entries without publishing them`() {
        val artifact = zipOf(*(0..256).map { "lib/$it.jar" to byteArrayOf(it.toByte()) }.toTypedArray())
        val cache = Files.createTempDirectory("portal-cache")

        assertThrows(IllegalArgumentException::class.java) {
            WorkerBundleMaterializer.materialize(PortalWorkerArtifact(artifact, sha256(artifact)), cache)
        }

        Files.list(cache).use { entries -> assertTrue(entries.noneMatch { !it.fileName.toString().startsWith(".worker-") }) }
    }

    @Test
    fun `rejects a symbolic link presented as the worker artifact`() {
        val target = zipOf("lib/worker.jar" to byteArrayOf(1))
        val linkedArtifact = Files.createTempDirectory("portal-link").resolve("linked-worker.zip")
        Files.createSymbolicLink(linkedArtifact, target)

        assertThrows(PortalWorkerArtifactUnavailableException::class.java) {
            WorkerBundleMaterializer.materialize(
                PortalWorkerArtifact(linkedArtifact, sha256(target)),
                Files.createTempDirectory("portal-cache"),
            )
        }
    }

    @Test
    fun `rejects a symbolic link presented as the cache directory`() {
        val artifact = zipOf("lib/worker.jar" to byteArrayOf(1))
        val realCache = Files.createTempDirectory("portal-real-cache")
        val linkedCache = Files.createTempDirectory("portal-cache-link").resolve("cache")
        Files.createSymbolicLink(linkedCache, realCache)

        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                WorkerBundleMaterializer.materialize(PortalWorkerArtifact(artifact, sha256(artifact)), linkedCache)
            }

        assertTrue(failure.message!!.contains("symbolic link"), failure.message)
        Files.list(realCache).use { entries -> assertTrue(entries.noneMatch { true }) }
    }

    @Test
    fun `rejects an unpublished cache collision`() {
        val artifact = zipOf("lib/worker.jar" to byteArrayOf(1))
        val digest = sha256(artifact)
        val cache = Files.createTempDirectory("portal-cache")
        Files.createDirectory(cache.resolve(digest))

        assertThrows(IllegalArgumentException::class.java) {
            WorkerBundleMaterializer.materialize(PortalWorkerArtifact(artifact, digest), cache)
        }
    }

    private fun zipOf(vararg entries: Pair<String, ByteArray>) =
        Files.createTempFile("portal-worker", ".zip").also { archive ->
        ZipOutputStream(Files.newOutputStream(archive)).use { zip ->
            entries.forEach { (name, bytes) ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
    }

    private fun sha256(file: java.nio.file.Path): String = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)).joinToString("") { "%02x".format(it) }
}
