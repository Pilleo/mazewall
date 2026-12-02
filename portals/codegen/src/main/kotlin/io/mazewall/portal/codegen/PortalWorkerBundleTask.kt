@file:OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)

package io.mazewall.portal.codegen

import io.mazewall.portal.PortalWorkerBundleFormat
import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Packages the curated worker runtime as a deterministic ZIP consumed by the portal runtime. */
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
    public fun bundle() {
        val jars =
            workerJars.files
                .asSequence()
                .filter { it.isFile && it.extension == "jar" }
                .map { file ->
                    val bytes = Files.size(file.toPath())
                    PortalWorkerBundleFormat.requireExpandedSize(bytes)
                    WorkerJar(file, sha256(file.toPath()), bytes)
                }.sortedWith(compareBy<WorkerJar> { it.digest }.thenBy { it.file.name })
                .distinctBy { it.digest }
                .toList()
        require(jars.isNotEmpty()) { "portal worker bundle has no JAR inputs" }
        PortalWorkerBundleFormat.requireEntryCount(jars.size)
        PortalWorkerBundleFormat.requireExpandedSize(jars.sumOf { it.bytes })
        val output = archiveFile.get().asFile.toPath()
        Files.createDirectories(output.parent)
        val staging = Files.createTempFile(output.parent, ".portal-worker-", ".zip")
        try {
            writeArchive(staging, jars)
            PortalWorkerBundleFormat.requireCompressedSize(Files.size(staging))
            val digest = sha256(staging)
            val digestOutput = digestFile.get().asFile.toPath()
            Files.createDirectories(digestOutput.parent)
            Files.move(staging, output, ATOMIC_MOVE, REPLACE_EXISTING)
            Files.writeString(digestOutput, "$digest\n")
        } finally {
            Files.deleteIfExists(staging)
        }
    }

    private fun writeArchive(
        output: Path,
        jars: List<WorkerJar>,
    ) {
        ZipOutputStream(Files.newOutputStream(output)).use { zip ->
            jars.forEach { jar ->
                val entry = ZipEntry("lib/${jar.digest.take(16)}-${jar.file.name}")
                entry.time = 0L
                zip.putNextEntry(entry)
                Files.newInputStream(jar.file.toPath()).use { it.copyTo(zip) }
                zip.closeEntry()
            }
        }
    }

    private data class WorkerJar(
        val file: java.io.File,
        val digest: String,
        val bytes: Long,
    )

    private fun sha256(file: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(file).use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            var read = input.read(buffer)
            while (read >= 0) {
                digest.update(buffer, 0, read)
                read = input.read(buffer)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }
}
