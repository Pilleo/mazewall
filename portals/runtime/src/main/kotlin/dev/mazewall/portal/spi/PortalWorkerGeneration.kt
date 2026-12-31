package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.PortalWorkerArtifact
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import java.util.jar.JarFile

@MazewallInternal
public class PortalWorkerLaunch(
    manifests: List<PortalServiceManifest>,
    public val artifact: PortalWorkerArtifact,
    public val measurement: PortalGenerationMeasurement = PortalGenerationMeasurement.Actual,
) {
    public val manifests: List<PortalServiceManifest> = java.util.List.copyOf(manifests)
}

/** Identity of actual launch inputs, captured independently on both sides before guest entry. */
@MazewallInternal
public data class PortalWorkerGeneration(
    public val inputs: String,
    public val manifests: String,
    public val runtime: String,
) {
    @MazewallInternal
    public companion object {
        private const val RESOURCE_ROOT = "META-INF/mazewall/portal"
        private const val MAX_METADATA_BYTES = 4096

        public fun capture(
            classpath: String,
            bundle: Path?,
            manifests: List<PortalServiceManifest>,
            expectedArtifactDigest: String? = null,
            budget: PortalMeasurementBudget = PortalMeasurementBudget(),
        ): PortalWorkerGeneration =
            capture(
                classpath = classpath,
                bundle = bundle,
                manifests = manifests,
                expectedArtifactDigest = expectedArtifactDigest,
                budget = budget,
                verifiedReceipt = null,
            )

        internal fun capture(
            classpath: String,
            bundle: Path?,
            manifests: List<PortalServiceManifest>,
            expectedArtifactDigest: String? = null,
            budget: PortalMeasurementBudget = PortalMeasurementBudget(),
            verifiedReceipt: VerifiedBundleReceipt?,
        ): PortalWorkerGeneration =
            PortalWorkerGeneration(
                digest(
                    buildString {
                        val artifactDigest = bundle?.let { resolveBundleDigest(it, budget, verifiedReceipt) }
                        require(expectedArtifactDigest == null || artifactDigest == expectedArtifactDigest.lowercase(java.util.Locale.ROOT)) {
                            "worker artifact changed after verified materialization"
                        }
                        appendLine(artifactDigest ?: "direct-classpath")
                        appendClasspathInputs(this, classpath, budget, verifiedReceipt)
                    },
                ),
                digest(manifests.sortedBy { it.serviceId.value }.joinToString("") { PortalServiceManifestCodec.encode(it) }),
                runtimeDigest(),
            )

        public fun captureRaw(
            workerClasspath: String,
            handlerClassName: String,
            handlerClasspath: List<Path>,
            budget: PortalMeasurementBudget = PortalMeasurementBudget(),
        ): PortalWorkerGeneration {
            RawPortalProtocol.validateHandlerClassName(handlerClassName)
            require(handlerClasspath.isNotEmpty() && handlerClasspath.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
                "raw portal requires 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} handler jars"
            }
            require(resources(workerClasspath, "$RESOURCE_ROOT/services.index", budget).isEmpty()) {
                "raw portal worker runtime must not expose generated service manifests"
            }
            val inputs = digest(
                buildString {
                    appendLine("raw-inputs-v1")
                    appendClasspathInputs(this, workerClasspath, budget)
                    appendLine("--raw-handler-classpath--")
                    handlerClasspath.forEach { jar ->
                        budget.entry()
                        require(Files.isRegularFile(jar, LinkOption.NOFOLLOW_LINKS)) {
                            "raw portal handler entry must be a regular file: $jar"
                        }
                        appendLine(jar.toAbsolutePath().normalize())
                        appendLine(fileDigest(jar, budget))
                    }
                },
            )
            val manifests = digest(RawPortalProtocol.rawManifestAttestationRecord(handlerClassName))
            return PortalWorkerGeneration(inputs, manifests, runtimeDigest())
        }

        @JvmOverloads
        public fun captureRuntime(
            workerClasspath: String,
            contractClassName: String,
            implementationClassName: String,
            schemaFingerprint: String,
            guestClasspath: List<Path>,
            budget: PortalMeasurementBudget = PortalMeasurementBudget(),
            typeAdapterClassNames: List<String> = emptyList(),
        ): PortalWorkerGeneration {
            val attestation =
                RuntimePortalProtocol.runtimeManifestAttestationRecord(
                    contractClassName,
                    implementationClassName,
                    schemaFingerprint,
                    typeAdapterClassNames,
                )
            require(guestClasspath.isNotEmpty() && guestClasspath.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
                "runtime portal requires 1..${PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES} guest jars"
            }
            require(resources(workerClasspath, "$RESOURCE_ROOT/services.index", budget).isEmpty()) {
                "runtime portal worker runtime must not expose generated service manifests"
            }
            val inputs = digest(
                buildString {
                    appendLine("runtime-inputs-v1")
                    appendClasspathInputs(this, workerClasspath, budget)
                    appendLine("--runtime-guest-classpath--")
                    guestClasspath.forEach { jar ->
                        budget.entry()
                        require(Files.isRegularFile(jar, LinkOption.NOFOLLOW_LINKS)) {
                            "runtime portal guest entry must be a regular file: $jar"
                        }
                        appendLine(jar.toAbsolutePath().normalize())
                        appendLine(fileDigest(jar, budget))
                    }
                },
            )
            return PortalWorkerGeneration(inputs, digest(attestation), runtimeDigest())
        }

        private fun resolveBundleDigest(
            bundle: Path,
            budget: PortalMeasurementBudget,
            verifiedReceipt: VerifiedBundleReceipt?,
        ): String {
            if (verifiedReceipt != null) {
                val normalized = bundle.toAbsolutePath().normalize()
                if (normalized == verifiedReceipt.sourcePath.toAbsolutePath().normalize()) {
                    budget.check()
                    val currentIdentity = FileIdentity.read(normalized)
                    require(
                        currentIdentity != null &&
                            currentIdentity.dev == verifiedReceipt.sourceDev &&
                            currentIdentity.ino == verifiedReceipt.sourceIno,
                    ) {
                        "worker artifact identity changed after verified materialization"
                    }
                    return verifiedReceipt.sourceSha256.lowercase(java.util.Locale.ROOT)
                }
            }
            return fileDigest(bundle, budget)
        }

        private fun resolveEntryDigest(
            path: Path,
            budget: PortalMeasurementBudget,
            verifiedReceipt: VerifiedBundleReceipt?,
        ): String {
            if (verifiedReceipt != null) {
                val normalized = path.toAbsolutePath().normalize()
                val cachedDigest = verifiedReceipt.entryDigestsByPath[normalized]
                if (cachedDigest != null) {
                    val expectedIdentity =
                        requireNotNull(verifiedReceipt.entryIdentitiesByPath[normalized]) {
                            "verified bundle receipt missing identity for classpath entry: $normalized"
                        }
                    budget.check()
                    val currentIdentity = FileIdentity.read(normalized)
                    require(currentIdentity == expectedIdentity) {
                        "worker classpath entry identity changed after verified materialization: $normalized"
                    }
                    return cachedDigest
                }
            }
            return fileDigest(path, budget)
        }

        private fun appendClasspathInputs(
            out: StringBuilder,
            classpath: String,
            budget: PortalMeasurementBudget,
            verifiedReceipt: VerifiedBundleReceipt? = null,
        ) {
            entries(classpath).forEach { path ->
                budget.entry()
                out.appendLine(path.toAbsolutePath().normalize())
                if (Files.isDirectory(path)) {
                    Files.walk(path, PortalMeasurementBudget.MAX_DEPTH).use { paths ->
                        paths
                            .peek { file ->
                                budget.entry()
                                require(!Files.isDirectory(file) || path.relativize(file).nameCount < PortalMeasurementBudget.MAX_DEPTH) {
                                    "worker classpath directory exceeds depth bound"
                                }
                            }.filter { Files.isRegularFile(it) }
                            .sorted()
                            .forEach { file ->
                                out.appendLine(path.relativize(file))
                                out.appendLine(resolveEntryDigest(file, budget, verifiedReceipt))
                            }
                    }
                } else {
                    out.appendLine(resolveEntryDigest(path, budget, verifiedReceipt))
                }
            }
        }

        private fun runtimeDigest(): String = digest(listOf("java.runtime.version", "java.vendor", "java.vm.name", "os.arch", "java.home").joinToString("\n") { "$it=${System.getProperty(it)}" })

        /** Reads metadata as data only: no worker classes or guest initializers are loaded in the host. */
        public fun readManifests(
            classpath: String,
            budget: PortalMeasurementBudget = PortalMeasurementBudget(),
        ): List<PortalServiceManifest> {
            val indexes = resources(classpath, "$RESOURCE_ROOT/services.index", budget)
            val ids = indexes.flatMap { it.removeSuffix("\n").split('\n') }.map(::PortalServiceId)
            require(ids.toSet().size == ids.size) { "duplicate worker manifest index service" }
            require(ids.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) { "too many worker manifests" }
            return ids.sortedBy { it.value }.map { id ->
                val records = resources(classpath, "$RESOURCE_ROOT/services/${id.value}", budget)
                require(records.size == 1) { "worker manifest must resolve exactly once: ${id.value}" }
                PortalServiceManifestCodec.decode(records.single()).also {
                    require(it.serviceId == id) { "worker manifest index identity mismatch" }
                }
            }
        }

        private fun resources(
            classpath: String,
            name: String,
            budget: PortalMeasurementBudget,
        ): List<String> =
            entries(classpath).flatMap { path ->
            budget.entry()
            if (Files.isDirectory(path)) {
                val resource = path.resolve(name)
                if (Files.exists(resource)) listOf(budget.file(resource) { readMetadata(it, budget) }) else emptyList()
            } else {
                JarFile(path.toFile()).use { jar ->
                    jar
                        .entries()
                         .asSequence()
                         .onEach { budget.entry() }
                        .filter { it.name == name }
                        .map { entry ->
                        jar.getInputStream(entry).use { readMetadata(it, budget) }
                    }.toList()
                }
            }
        }

        private fun readMetadata(
            stream: java.io.InputStream,
            budget: PortalMeasurementBudget,
        ): String {
            val result = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(MAX_METADATA_BYTES + 1)
            var count = budget.read(stream, buffer)
            while (count >= 0) {
                require(result.size() + count <= MAX_METADATA_BYTES) { "oversized worker generation metadata" }
                result.write(buffer, 0, count)
                count = budget.read(stream, buffer)
            }
            return result.toString(Charsets.UTF_8)
        }

        private fun entries(classpath: String): List<Path> {
            require(classpath.isNotBlank()) { "worker generation requires a classpath" }
            require(classpath.length <= PortalMeasurementBudget.MAX_CLASSPATH_CHARS) { "worker classpath exceeds character bound" }
            val paths = classpath.split(java.io.File.pathSeparator)
            require(paths.size <= PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) { "too many worker classpath entries" }
            return paths.map { entry ->
                require(entry.isNotBlank() && '*' !in entry && '\n' !in entry && '\r' !in entry) { "worker generation requires explicit canonical classpath entries" }
                Path.of(entry)
            }
        }

        private fun fileDigest(
            path: Path,
            budget: PortalMeasurementBudget,
        ): String {
            val hash = MessageDigest.getInstance("SHA-256")
            budget.file(path) { stream ->
                val buffer = ByteArray(8192)
                var count = budget.read(stream, buffer)
                while (count >= 0) {
                    hash.update(buffer, 0, count)
                    count = budget.read(stream, buffer)
                }
            }
            return hash.digest().toHex()
        }

        private fun digest(value: String): String = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)).toHex()

        private fun ByteArray.toHex(): String =
            java.util.HexFormat
            .of()
            .formatHex(this)
    }
}
