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
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic Spring Boot 4 AOT Fat JAR sealer injecting archive-only `spring.properties`
 * and all six `META-INF/sbob/` artifacts without outer JAR signatures.
 */
public object JarSealer {
    private const val SPRING_PROPS_PATH = "BOOT-INF/classes/spring.properties"
    private const val FIXED_ZIP_YEAR = 2020
    private val fixedLocalTime: LocalDateTime = LocalDateTime.of(FIXED_ZIP_YEAR, 1, 1, 0, 0, 0)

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

        val entries = TreeMap<String, ByteArray>()
        ZipInputStream(Files.newInputStream(inputJar)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                if (!entry.isDirectory && !entry.name.startsWith(SbobSealManifest.SBOB_PREFIX)) {
                    entries[entry.name] = zis.readAllBytes()
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }

        if (options.embedSpringAotProperty) {
            entries[SPRING_PROPS_PATH] = mergeSpringAotProperty(entries[SPRING_PROPS_PATH])
        }

        val tempPreSeal = Files.createTempFile("sbob-preseal-", ".jar")
        try {
            writeDeterministicZip(tempPreSeal, entries)
            val rawUniverse = FatJarUniverse.open(tempPreSeal, options.packagingLayout)
            val universe = JarNameOverrideUniverse(rawUniverse, inputJar.fileName.toString())
            val result = SbobGenerator.analyze(universe, options)
            entries[SbobSealManifest.PATH_BASE_YAML] =
                RuntimeProfileCodec.toYaml(result.baseProfile).toByteArray(StandardCharsets.UTF_8)
            entries[SbobSealManifest.PATH_JVM_YAML] =
                result.jvmProfile.toYaml().toByteArray(StandardCharsets.UTF_8)
            entries[SbobSealManifest.PATH_CLASSES_ALLOW] =
                result.classesAllow.toByteArray(StandardCharsets.UTF_8)
            entries[SbobSealManifest.PATH_PROXIES_ALLOW] =
                result.proxiesAllow.toByteArray(StandardCharsets.UTF_8)
            entries[SbobSealManifest.PATH_LOADER_SHA256] =
                result.loaderSha256.toByteArray(StandardCharsets.UTF_8)
            entries[SbobSealManifest.PATH_SEAL_YAML] =
                result.sealManifest.toYaml().toByteArray(StandardCharsets.UTF_8)

            outputJar.parent?.let { Files.createDirectories(it) }
            writeDeterministicZip(outputJar, entries)
            return result
        } finally {
            Files.deleteIfExists(tempPreSeal)
        }
    }

    private class JarNameOverrideUniverse(
        private val delegate: ClasspathUniverse,
        override val jarName: String,
    ) : ClasspathUniverse by delegate

    private fun mergeSpringAotProperty(existing: ByteArray?): ByteArray {
        val props = Properties()
        if (existing != null) {
            props.load(ByteArrayInputStream(existing))
        }
        if (props.getProperty("spring.aot.enabled")?.trim()?.lowercase() == "false") {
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
        entries: Map<String, ByteArray>,
    ) {
        ZipOutputStream(Files.newOutputStream(target)).use { zos ->
            for (name in entries.keys.sorted()) {
                val bytes = entries.getValue(name)
                zos.putNextEntry(createZipEntry(name, bytes))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    private fun createZipEntry(
        name: String,
        bytes: ByteArray,
    ): ZipEntry {
        val entry = ZipEntry(name).apply { timeLocal = fixedLocalTime }
        if (name.endsWith(".jar")) {
            entry.method = ZipEntry.STORED
            entry.size = bytes.size.toLong()
            entry.compressedSize = bytes.size.toLong()
            entry.crc = CRC32().apply { update(bytes) }.value
        }
        return entry
    }
}
