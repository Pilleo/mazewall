package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.ZipHygieneScanner
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDateTime
import java.util.Properties
import java.util.TreeMap
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic Spring Boot 4 AOT Fat JAR sealer injecting archive-only `spring.properties`
 * and all six `META-INF/sbob/` artifacts without outer JAR signatures.
 */
public object JarSealer {
    private const val SPRING_PROPS_PATH = "BOOT-INF/classes/spring.properties"
    private const val META_INF_DIR = "META-INF/"
    private const val MANIFEST_PATH = "META-INF/MANIFEST.MF"
    private const val FIXED_ZIP_YEAR = 2020
    private val fixedLocalTime: LocalDateTime = LocalDateTime.of(FIXED_ZIP_YEAR, 1, 1, 0, 0, 0)
    private val emptyBytes: ByteArray = ByteArray(0)

    /** Analyzes and seals [inputJar] into deterministic [outputJar], returning the emitted [GeneratorResult]. */
    public fun sealFatJar(
        inputJar: Path,
        outputJar: Path,
        options: GeneratorOptions = GeneratorOptions(),
    ): GeneratorResult {
        val scan = ZipHygieneScanner.scanJar(inputJar)
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Input JAR contains outer signatures (META-INF/*.SF|RSA|DSA|EC) and cannot be SBoB-sealed",
            )
        }

        val entries = TreeMap<String, SealedZipEntry>()
        val directories = sortedSetOf<String>()
        readInputEntries(inputJar, entries, directories)

        if (options.embedSpringAotProperty) {
            val existing = entries[SPRING_PROPS_PATH]
            entries[SPRING_PROPS_PATH] = SealedZipEntry(mergeSpringAotProperty(existing?.bytes), existing?.comment)
        }
        addAncestorDirectories(entries.keys, directories)

        val tempPreSeal = Files.createTempFile("sbob-preseal-", ".jar")
        try {
            writeDeterministicZip(tempPreSeal, entries, directories)
            val rawUniverse = FatJarUniverse.open(tempPreSeal, options.packagingLayout)
            val universe = (rawUniverse as? SnapshotUniverse)?.withJarName(inputJar.fileName.toString()) ?: rawUniverse
            val result = SbobGenerator.analyze(universe, options)
            putSbobArtifacts(entries, result)
            addAncestorDirectories(entries.keys, directories)

            outputJar.parent?.let { Files.createDirectories(it) }
            writeDeterministicZip(outputJar, entries, directories)
            return result
        } finally {
            Files.deleteIfExists(tempPreSeal)
        }
    }

    private class SealedZipEntry(
        val bytes: ByteArray,
        val comment: String? = null,
    )

    private fun readInputEntries(
        inputJar: Path,
        entries: MutableMap<String, SealedZipEntry>,
        directories: MutableSet<String>,
    ) {
        ZipFile(inputJar.toFile()).use { zip ->
            val enum = zip.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                val name = entry.name
                if (name.startsWith(SbobSealManifest.SBOB_PREFIX)) {
                    continue
                }
                if (entry.isDirectory) {
                    directories.add(if (name.endsWith('/')) name else "$name/")
                } else {
                    val bytes = zip.getInputStream(entry).use { it.readAllBytes() }
                    entries[name] = SealedZipEntry(bytes, entry.comment)
                }
            }
        }
    }

    private fun putSbobArtifacts(
        entries: MutableMap<String, SealedZipEntry>,
        result: GeneratorResult,
    ) {
        entries[SbobSealManifest.PATH_BASE_YAML] =
            SealedZipEntry(RuntimeProfileCodec.toYaml(result.baseProfile).toByteArray(StandardCharsets.UTF_8))
        entries[SbobSealManifest.PATH_JVM_YAML] =
            SealedZipEntry(result.jvmProfile.toYaml().toByteArray(StandardCharsets.UTF_8))
        entries[SbobSealManifest.PATH_CLASSES_ALLOW] =
            SealedZipEntry(result.classesAllow.toByteArray(StandardCharsets.UTF_8))
        entries[SbobSealManifest.PATH_PROXIES_ALLOW] =
            SealedZipEntry(result.proxiesAllow.toByteArray(StandardCharsets.UTF_8))
        entries[SbobSealManifest.PATH_LOADER_SHA256] =
            SealedZipEntry(result.loaderSha256.toByteArray(StandardCharsets.UTF_8))
        entries[SbobSealManifest.PATH_SEAL_YAML] =
            SealedZipEntry(result.sealManifest.toYaml().toByteArray(StandardCharsets.UTF_8))
    }

    private fun addAncestorDirectories(
        filePaths: Iterable<String>,
        directories: MutableSet<String>,
    ) {
        for (path in filePaths) {
            var slash = path.indexOf('/')
            while (slash >= 0) {
                val dir = path.substring(0, slash + 1)
                if (dir != "/") {
                    directories.add(dir)
                }
                slash = path.indexOf('/', slash + 1)
            }
        }
    }

    private fun mergeSpringAotProperty(existing: ByteArray?): ByteArray {
        val props = Properties()
        if (existing != null) {
            props.load(ByteArrayInputStream(existing))
        }
        if (props.getProperty("spring.aot.enabled")?.trim()?.lowercase(java.util.Locale.ROOT) == "false") {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_SPRING_AOT,
                "Explicit spring.aot.enabled=false in archive spring.properties conflicts with SBoB sealing",
            )
        }
        props.setProperty("spring.aot.enabled", "true")
        val sortedLines = props.stringPropertyNames().sorted().map { key -> "$key=${props.getProperty(key)}" }
        return sortedLines.joinToString("\n", postfix = "\n").toByteArray(StandardCharsets.UTF_8)
    }

    private fun writeDeterministicZip(
        target: Path,
        entries: Map<String, SealedZipEntry>,
        directories: Set<String>,
    ) {
        ZipOutputStream(Files.newOutputStream(target)).use { zos ->
            val orderedNames = buildList {
                if (META_INF_DIR in directories) {
                    add(META_INF_DIR)
                }
                if (MANIFEST_PATH in entries) {
                    add(MANIFEST_PATH)
                }
                val rest = sortedSetOf<String>()
                rest.addAll(directories)
                rest.addAll(entries.keys)
                rest.remove(META_INF_DIR)
                rest.remove(MANIFEST_PATH)
                addAll(rest)
            }
            for (name in orderedNames) {
                val entryData = entries[name]
                val bytes = entryData?.bytes ?: emptyBytes
                zos.putNextEntry(createZipEntry(name, bytes, entryData?.comment))
                if (bytes.isNotEmpty()) {
                    zos.write(bytes)
                }
                zos.closeEntry()
            }
        }
    }

    private fun createZipEntry(
        name: String,
        bytes: ByteArray,
        comment: String?,
    ): ZipEntry {
        val entry =
            ZipEntry(name).apply {
                timeLocal = fixedLocalTime
                if (comment != null) {
                    this.comment = comment
                }
            }
        if (name.endsWith('/') || name.endsWith(".jar")) {
            entry.method = ZipEntry.STORED
            entry.size = bytes.size.toLong()
            entry.compressedSize = bytes.size.toLong()
            entry.crc = CRC32().apply { update(bytes) }.value
        }
        return entry
    }
}
