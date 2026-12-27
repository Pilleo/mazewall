@file:OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)

package io.mazewall.portal.codegen

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.spi.PortalWorkerBundleFormat
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Packages the curated worker runtime as a deterministic ZIP consumed by the portal runtime. */
@MazewallInternal
@CacheableTask
public abstract class PortalWorkerBundleTask : DefaultTask() {
    // Archive entries embed each JAR's basename and exact bytes.
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    public abstract val workerJars: ConfigurableFileCollection

    @get:OutputFile
    public abstract val archiveFile: RegularFileProperty

    /** SHA-256 of [archiveFile], suitable for a [io.mazewall.portal.PortalWorkerArtifact]. */
    @get:OutputFile
    public abstract val digestFile: RegularFileProperty

    @TaskAction
    public fun bundle(): Unit = bundle { outputs -> GeneratedOutputPublisher.publish(outputs) }

    internal fun bundle(
        openJar: (Path) -> InputStream = { Files.newInputStream(it) },
        publish: (List<Pair<Path, Path>>) -> Unit,
    ) {
        val jars =
            workerJars.files
                .asSequence()
                .filter { it.isFile && it.extension == "jar" }
                .map { file ->
                    PortalWorkerBundleFormat.requireLibraryName(file.name)
                    val bytes = Files.size(file.toPath())
                    PortalWorkerBundleFormat.requireExpandedSize(bytes)
                    WorkerJar(file, digestBytes(file.toPath(), bytes, open = openJar), bytes)
                }.sortedWith(compareBy<WorkerJar> { it.digest }.thenBy { it.file.name })
                .distinctBy { it.digest }
                .toList()
        require(jars.isNotEmpty()) { "portal worker bundle has no JAR inputs" }
        PortalWorkerBundleFormat.requireEntryCount(jars.size)
        PortalWorkerBundleFormat.requireExpandedSize(jars.sumOf { it.bytes })
        val archive = archiveFile.get().asFile.toPath()
        val digest = digestFile.get().asFile.toPath()
        for (destination in listOf(archive, digest)) {
            require(!Files.exists(destination, NOFOLLOW_LINKS) || Files.isRegularFile(destination, NOFOLLOW_LINKS)) {
                "portal worker bundle output must be a regular file: $destination"
            }
        }
        withStagedFile(archive) { staging ->
            writeArchive(staging, jars, openJar)
            val archiveBytes = Files.size(staging)
            PortalWorkerBundleFormat.requireCompressedSize(archiveBytes)
            withStagedFile(digest) { stagedDigest ->
                Files.writeString(stagedDigest, "${digestBytes(staging, archiveBytes) { Files.newInputStream(it) }}\n")
                publish(listOf(staging to archive, stagedDigest to digest))
            }
        }
    }

    private fun withStagedFile(
        destination: Path,
        action: (Path) -> Unit,
    ) {
        Files.createDirectories(destination.parent)
        val staging = Files.createTempFile(destination.parent, ".portal-worker-", ".staging")
        AutoCloseable { Files.deleteIfExists(staging) }.use { action(staging) }
    }

    private fun writeArchive(
        output: Path,
        jars: List<WorkerJar>,
        openJar: (Path) -> InputStream,
    ) {
        ZipOutputStream(Files.newOutputStream(output)).use { zip ->
            jars.forEach { jar ->
                val entry = ZipEntry("lib/${jar.digest.take(16)}-${jar.file.name}")
                entry.time = 0L
                zip.putNextEntry(entry)
                require(digestBytes(jar.file.toPath(), jar.bytes, zip, openJar) == jar.digest) {
                    "portal worker bundle JAR changed while packaging: ${jar.file}"
                }
                zip.closeEntry()
            }
        }
    }

    private data class WorkerJar(
        val file: java.io.File,
        val digest: String,
        val bytes: Long,
    )

    private fun digestBytes(
        file: Path,
        expectedBytes: Long,
        output: OutputStream = OutputStream.nullOutputStream(),
        open: (Path) -> InputStream,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        open(file).use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            var copied = 0L
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                copied += read
                require(copied <= expectedBytes) { "portal worker bundle input grew while reading: $file" }
                digest.update(buffer, 0, read)
                output.write(buffer, 0, read)
            }
            require(copied == expectedBytes) { "portal worker bundle input shrank while reading: $file" }
        }
        return HexFormat.of().formatHex(digest.digest())
    }
}
