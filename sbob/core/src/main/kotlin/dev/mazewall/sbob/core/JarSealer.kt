package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.FrameworkAdapterRegistry
import dev.mazewall.sbob.core.internal.ZipHygieneScanner
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.time.LocalDateTime
import java.util.TreeMap
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic JVM Fat JAR sealer running optional [SbobFrameworkAdapter.preparePreSealEntries]
 * hooks and embedding all six `META-INF/sbob/` artifacts without outer JAR signatures.
 */
public object JarSealer {
    private const val META_INF_DIR = "META-INF/"
    private const val MANIFEST_PATH = "META-INF/MANIFEST.MF"
    private const val FIXED_ZIP_YEAR = 2020
    private val fixedLocalTime: LocalDateTime = LocalDateTime.of(FIXED_ZIP_YEAR, 1, 1, 0, 0, 0)
    private val emptyBytes: ByteArray = ByteArray(0)
    private val sealedJarPermissions = PosixFilePermissions.fromString("rw-r--r--")

    /** Analyzes and seals [inputJar] into deterministic [outputJar], returning the emitted [GeneratorResult]. */
    public fun sealFatJar(
        inputJar: Path,
        outputJar: Path,
        options: GeneratorOptions = GeneratorOptions(),
    ): GeneratorResult {
        validateFatJarInputs(inputJar, options)
        val rawBytes = Files.readAllBytes(inputJar)
        val (scan, verifiedEntries) = ZipHygieneScanner.readVerifiedEntries(rawBytes, inputJar.toString())
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Input JAR contains outer signatures (META-INF/*.SF|RSA|DSA|EC) and cannot be SBoB-sealed",
            )
        }

        val entries = TreeMap<String, ByteArray>()
        val directories = sortedSetOf<String>()
        populateFromVerifiedScan(scan, verifiedEntries, entries, directories)

        FrameworkAdapterRegistry.load(options).use { loaded ->
            if (options.embedFrameworkProperties && loaded.adapters.isNotEmpty()) {
                applyAdapterMutations(loaded.adapters, options, entries, directories)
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

                writeAndVerifyAtomically(outputJar, entries, directories)
                return result
            } finally {
                Files.deleteIfExists(tempPreSeal)
            }
        }
    }

    private fun validateFatJarInputs(
        inputJar: Path,
        options: GeneratorOptions,
    ) {
        if (options.packagingLayout == PackagingLayout.NATIVE_BINARY ||
            options.packagingLayout == PackagingLayout.CLASSPATH_DIR
        ) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "JarSealer does not support packaging layout ${options.packagingLayout}",
            )
        }
        if (!Files.isRegularFile(inputJar)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Archive is not a regular file: $inputJar")
        }
    }

    private fun populateFromVerifiedScan(
        scan: ZipHygieneScanner.CentralDirectoryScan,
        verifiedEntries: Map<String, ByteArray>,
        entries: MutableMap<String, ByteArray>,
        directories: MutableSet<String>,
    ) {
        for (entryName in scan.entryNames) {
            if (entryName.startsWith(SbobSealManifest.SBOB_PREFIX)) {
                continue
            }
            if (entryName.endsWith('/')) {
                directories.add(entryName)
            }
        }
        for ((name, bytes) in verifiedEntries) {
            if (!name.startsWith(SbobSealManifest.SBOB_PREFIX)) {
                entries[name] = bytes
            }
        }
    }

    private fun applyAdapterMutations(
        adapters: List<SbobFrameworkAdapter>,
        options: GeneratorOptions,
        entries: MutableMap<String, ByteArray>,
        directories: MutableSet<String>,
    ) {
        val rawMutable = LinkedHashMap<String, ByteArray>(entries)
        for (adapter in adapters) {
            adapter.preparePreSealEntries(rawMutable, options)
        }
        entries.clear()
        val seenKeys = HashSet<String>(rawMutable.size + directories.size)
        seenKeys.addAll(directories)
        for ((key, bytes) in rawMutable) {
            if (key.endsWith('/') ||
                key.startsWith(SbobSealManifest.SBOB_PREFIX) ||
                ZipHygieneScanner.isSignatureEntry(key)
            ) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Adapter produced forbidden pre-seal entry key: '$key'",
                )
            }
            ZipHygieneScanner.validateEntryName(key, seenKeys)
            entries[key] = bytes
        }
    }

    private fun requireOutputParent(
        outAbs: Path,
        outputJar: Path,
    ): Path =
        outAbs.parent
            ?: throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Output JAR path has no parent directory: $outputJar")

    private fun writeAndVerifyAtomically(
        outputJar: Path,
        entries: Map<String, ByteArray>,
        directories: Set<String>,
    ) {
        val outAbs = outputJar.toAbsolutePath().normalize()
        val parent = requireOutputParent(outAbs, outputJar)
        Files.createDirectories(parent)
        val tempSealed = Files.createTempFile(parent, ".sbob-sealed-", ".tmp")
        var primary: Throwable? = null
        var cleanupError: IOException? = null
        try {
            writeDeterministicZip(tempSealed, entries, directories)
            Files.getFileAttributeView(tempSealed, PosixFileAttributeView::class.java)?.setPermissions(sealedJarPermissions)
            val _ = SealVerifier.loadVerifiedFatJar(tempSealed)
            try {
                Files.move(tempSealed, outAbs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tempSealed, outAbs, StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture primary failure so temp-file deletion failures attach as suppressed instead of masking it.
            @Suppress("TooGenericExceptionCaught")
            failure: Throwable,
        ) {
            primary = failure
            throw failure
        } finally {
            try {
                Files.deleteIfExists(tempSealed)
            } catch (ex: IOException) {
                if (primary != null) {
                    primary.addSuppressed(ex)
                } else {
                    cleanupError = ex
                }
            }
        }
        if (cleanupError != null) {
            throw cleanupError
        }
    }

    private fun putSbobArtifacts(
        entries: MutableMap<String, ByteArray>,
        result: GeneratorResult,
    ) {
        entries[SbobSealManifest.PATH_BASE_YAML] = RuntimeProfileCodec.toYaml(result.baseProfile).toByteArray(StandardCharsets.UTF_8)
        entries[SbobSealManifest.PATH_JVM_YAML] = result.jvmProfile.toYaml().toByteArray(StandardCharsets.UTF_8)
        entries[SbobSealManifest.PATH_CLASSES_ALLOW] = result.classesAllow.toByteArray(StandardCharsets.UTF_8)
        entries[SbobSealManifest.PATH_PROXIES_ALLOW] = result.proxiesAllow.toByteArray(StandardCharsets.UTF_8)
        entries[SbobSealManifest.PATH_LOADER_SHA256] = result.loaderSha256.toByteArray(StandardCharsets.UTF_8)
        entries[SbobSealManifest.PATH_SEAL_YAML] = result.sealManifest.toYaml().toByteArray(StandardCharsets.UTF_8)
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

    private fun writeDeterministicZip(
        target: Path,
        entries: Map<String, ByteArray>,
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
                val bytes = entries[name] ?: emptyBytes
                zos.putNextEntry(createZipEntry(name, bytes))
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
    ): ZipEntry =
        ZipEntry(name).apply {
            timeLocal = fixedLocalTime
            if (name.endsWith("/") || name.endsWith(".jar")) {
                method = ZipEntry.STORED
                size = bytes.size.toLong()
                compressedSize = bytes.size.toLong()
                crc = CRC32().apply { update(bytes) }.value
            }
        }
}
