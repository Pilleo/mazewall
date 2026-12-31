package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.util.Collections
import java.util.TreeMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Immutable sink lookup table mapping exact method signatures and configurable NIO/RAF sinks
 * to coarse [JvmEffect] domains, identified deterministically by [catalogSha256].
 */
internal class SinkCatalogTable(
    allEntries: List<SinkCatalog.CatalogEntry>,
    configurableChannelSinks: Set<MethodSignature>,
    configurableRandomAccessFileSinks: Set<MethodSignature>,
    val catalogSha256: String,
) {
    val allEntries: List<SinkCatalog.CatalogEntry> = Collections.unmodifiableList(allEntries.toList())

    val configurableChannelSinks: Set<MethodSignature> =
        Collections.unmodifiableSet(LinkedHashSet(configurableChannelSinks))

    val configurableRandomAccessFileSinks: Set<MethodSignature> =
        Collections.unmodifiableSet(LinkedHashSet(configurableRandomAccessFileSinks))

    internal val exactLookup: Map<MethodSignature, Set<JvmEffect>> =
        Collections.unmodifiableMap(
            this.allEntries.associate { entry ->
                MethodSignature(entry.owner, entry.methodName, entry.descriptor) to
                    Collections.unmodifiableSet(entry.effects.toSortedSet())
            },
        )

    val knownSinkOwners: Set<String> =
        Collections.unmodifiableSet(
            LinkedHashSet<String>().apply {
                this@SinkCatalogTable.allEntries.forEach { add(it.owner) }
                this@SinkCatalogTable.configurableChannelSinks.forEach { add(it.owner) }
                this@SinkCatalogTable.configurableRandomAccessFileSinks.forEach { add(it.owner) }
            },
        )

    fun effectsForExactCall(sig: MethodSignature): Set<JvmEffect> = exactLookup[sig].orEmpty()

    fun isConfigurableOpenChannel(sig: MethodSignature): Boolean = sig in configurableChannelSinks

    fun isConfigurableRandomAccessFile(sig: MethodSignature): Boolean = sig in configurableRandomAccessFileSinks
}

/**
 * Authoritative mapping from OpenJDK 25 standard-library sink signatures to coarse [JvmEffect] domains,
 * including special handling for read-only vs write-mutating NIO open options and `RandomAccessFile` modes.
 *
 * The table lives in the shared [RESOURCE_PATH] resource so GraalVM Path B (`:sbob:graalvm-feature`) consumes
 * byte-identical sink data. Callers may extend [DEFAULT] additively via [withExtraSinks].
 */
internal object SinkCatalog {
    /** Classpath resource holding the shared sink table. */
    const val RESOURCE_PATH: String = "/dev/mazewall/sbob/core/jdk-sink-catalog.tsv"

    private const val COLUMN_COUNT = 3
    private const val EFFECT_PREFIX = "JVM_EFFECT_"
    private const val MAX_EXTRA_SINK_BYTES: Long = 4L * 1024L * 1024L
    internal const val MAX_TOTAL_EXTRA_SINK_BYTES: Long = 16L * 1024L * 1024L

    private val effectsByShortName: Map<String, JvmEffect> =
        JvmEffect.entries.associateBy { it.name.removePrefix(EFFECT_PREFIX) }

    data class CatalogEntry(
        val owner: String,
        val methodName: String,
        val descriptor: String,
        val effects: Set<JvmEffect>,
    )

    val DEFAULT: SinkCatalogTable = loadCatalog()

    val catalogSha256: String
        get() = DEFAULT.catalogSha256

    val allEntries: List<CatalogEntry>
        get() = DEFAULT.allEntries

    val configurableChannelSinks: Set<MethodSignature>
        get() = DEFAULT.configurableChannelSinks

    val configurableRandomAccessFileSinks: Set<MethodSignature>
        get() = DEFAULT.configurableRandomAccessFileSinks

    val knownSinkOwners: Set<String>
        get() = DEFAULT.knownSinkOwners

    val tlsTriggerPrefixes: Set<String> =
        setOf(
            "javax/net/ssl/",
            "sun/security/ssl/",
            "jdk/internal/net/http/",
            "java/net/http/",
            "java/security/KeyStore",
            "java/security/Signature",
            "java/security/KeyPairGenerator",
            "java/security/KeyAgreement",
            "java/net/URL",
        )

    fun effectsForExactCall(sig: MethodSignature): Set<JvmEffect> = DEFAULT.effectsForExactCall(sig)

    fun isConfigurableOpenChannel(sig: MethodSignature): Boolean = DEFAULT.isConfigurableOpenChannel(sig)

    fun isConfigurableRandomAccessFile(sig: MethodSignature): Boolean = DEFAULT.isConfigurableRandomAccessFile(sig)

    /**
     * Loads union-only additive `EXACT` sink TSV files from [extraPaths] on top of [DEFAULT].
     * Rejects symlinks, directories, missing or oversized files, malformed UTF-8, non-`EXACT`
     * entries, unknown effects, and any override of built-in JDK signatures.
     */
    fun withExtraSinks(extraPaths: List<Path>): SinkCatalogTable {
        if (extraPaths.isEmpty()) return DEFAULT
        var totalBytes = 0L
        val contents =
            extraPaths.map { path ->
                val remaining = MAX_TOTAL_EXTRA_SINK_BYTES - totalBytes
                val bytes = readExtraSinkBytes(path, remaining)
                totalBytes += bytes.size.toLong()
                path.toString() to bytes
            }
        return withExtraSinkContents(contents)
    }

    /**
     * Parses union-only additive `EXACT` sink TSV payloads on top of [DEFAULT] and computes a
     * deterministic composite SHA-256 digest over base and canonically sorted extra signatures.
     */
    fun withExtraSinkContents(entries: List<Pair<String, ByteArray>>): SinkCatalogTable {
        if (entries.isEmpty()) return DEFAULT
        val mergedExtra = TreeMap<MethodSignature, MutableSet<JvmEffect>>()
        var totalBytes = 0L
        for ((sourceLabel, rawBytes) in entries) {
            val size = rawBytes.size.toLong()
            if (size > MAX_TOTAL_EXTRA_SINK_BYTES - totalBytes) {
                failCatalog("Extra sinks total size exceeds cumulative limit ($MAX_TOTAL_EXTRA_SINK_BYTES bytes) at '$sourceLabel'")
            }
            totalBytes += size
            mergeExtraSinkPayload(sourceLabel, rawBytes, mergedExtra)
        }
        if (mergedExtra.isEmpty()) return DEFAULT
        val compositeSha256 = computeCompositeDigest(mergedExtra)
        val combinedEntries =
            buildList {
                addAll(DEFAULT.allEntries)
                for ((sig, fx) in mergedExtra) {
                    add(CatalogEntry(sig.owner, sig.name, sig.descriptor, fx.toSet()))
                }
            }
        return SinkCatalogTable(
            allEntries = combinedEntries,
            configurableChannelSinks = DEFAULT.configurableChannelSinks,
            configurableRandomAccessFileSinks = DEFAULT.configurableRandomAccessFileSinks,
            catalogSha256 = compositeSha256,
        )
    }

    private fun readExtraSinkBytes(
        path: Path,
        remainingBudget: Long,
    ): ByteArray {
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                failCatalog("Missing extra sinks file: $path")
            } catch (ex: IOException) {
                failCatalog("Failed to stat extra sinks file '$path': ${ex.message.orEmpty()}", ex)
            }
        if (attrs.isSymbolicLink) {
            failCatalog("Refusing symlink extra sinks file: $path")
        }
        if (!attrs.isRegularFile) {
            failCatalog("Extra sinks path is not a regular file: $path")
        }
        if (attrs.size() > MAX_EXTRA_SINK_BYTES) {
            failCatalog("Extra sinks file '$path' (${attrs.size()} bytes) exceeds limit ($MAX_EXTRA_SINK_BYTES bytes)")
        }
        if (attrs.size() > remainingBudget) {
            failCatalog("Extra sinks file '$path' (${attrs.size()} bytes) exceeds cumulative limit ($MAX_TOTAL_EXTRA_SINK_BYTES bytes)")
        }
        val readCap = minOf(MAX_EXTRA_SINK_BYTES, remainingBudget)
        val bytes =
            try {
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                    input.readNBytes((readCap + 1L).toInt())
                }
            } catch (ex: IOException) {
                failCatalog("Failed to read extra sinks file '$path': ${ex.message.orEmpty()}", ex)
            }
        if (bytes.size.toLong() > MAX_EXTRA_SINK_BYTES) {
            failCatalog("Extra sinks file '$path' exceeds limit ($MAX_EXTRA_SINK_BYTES bytes)")
        }
        if (bytes.size.toLong() > remainingBudget) {
            failCatalog("Extra sinks file '$path' exceeds cumulative limit ($MAX_TOTAL_EXTRA_SINK_BYTES bytes)")
        }
        return bytes
    }

    private fun mergeExtraSinkPayload(
        sourceLabel: String,
        rawBytes: ByteArray,
        mergedExtra: MutableMap<MethodSignature, MutableSet<JvmEffect>>,
    ) {
        if (rawBytes.size.toLong() > MAX_EXTRA_SINK_BYTES) {
            failCatalog("Extra sinks payload '$sourceLabel' (${rawBytes.size} bytes) exceeds limit ($MAX_EXTRA_SINK_BYTES bytes)")
        }
        val text = decodeStrictUtf8(sourceLabel, rawBytes)
        for (raw in text.lines()) {
            val line = raw.trimEnd('\r')
            if (line.isNotBlank() && !line.trimStart().startsWith("#")) {
                parseExtraSinkLine(sourceLabel, line, mergedExtra)
            }
        }
    }

    private fun decodeStrictUtf8(
        sourceLabel: String,
        rawBytes: ByteArray,
    ): String =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(rawBytes))
                .toString()
        } catch (ex: CharacterCodingException) {
            failCatalog("Invalid UTF-8 in extra sinks file '$sourceLabel': ${ex.message.orEmpty()}", ex)
        }

    private fun parseExtraSinkLine(
        sourceLabel: String,
        line: String,
        mergedExtra: MutableMap<MethodSignature, MutableSet<JvmEffect>>,
    ) {
        val cols = line.split('\t')
        if (cols.size != COLUMN_COUNT) {
            failCatalog("Malformed extra sinks line in '$sourceLabel': expected 3 tab-separated columns")
        }
        if (cols[0] != "EXACT") {
            failCatalog("Unsupported extra sink kind '${cols[0]}' in '$sourceLabel'; only EXACT is allowed")
        }
        val sig = parseExtraSignature(sourceLabel, cols[1])
        if (isBuiltinSignature(sig)) {
            failCatalog("Extra sinks file '$sourceLabel' cannot override built-in JDK signature: $sig")
        }
        val effects = parseExtraEffects(sourceLabel, cols[2])
        mergedExtra.computeIfAbsent(sig) { sortedSetOf() }.addAll(effects)
    }

    private fun parseExtraSignature(
        sourceLabel: String,
        rawSig: String,
    ): MethodSignature {
        if (rawSig.any { it.isWhitespace() || MarkdownSanitizer.isControlOrBidiChar(it) }) {
            failCatalog("Invalid characters in extra sink signature in '$sourceLabel'")
        }
        return try {
            MethodSignature.parse(rawSig)
        } catch (ex: IllegalArgumentException) {
            failCatalog("Malformed extra sink signature '$rawSig' in '$sourceLabel': ${ex.message.orEmpty()}", ex)
        }
    }

    private fun parseExtraEffects(
        sourceLabel: String,
        column: String,
    ): Set<JvmEffect> {
        if (column.isBlank()) {
            failCatalog("Empty effect list in extra sinks file '$sourceLabel'")
        }
        val result = sortedSetOf<JvmEffect>()
        for (rawToken in column.split(',')) {
            val token = rawToken.trim()
            val effect =
                effectsByShortName[token]
                    ?: failCatalog("Unknown effect '$token' in extra sinks file '$sourceLabel'")
            result.add(effect)
        }
        return result
    }

    private fun isBuiltinSignature(sig: MethodSignature): Boolean =
        sig in DEFAULT.exactLookup ||
            sig in DEFAULT.configurableChannelSinks ||
            sig in DEFAULT.configurableRandomAccessFileSinks

    private fun computeCompositeDigest(mergedExtra: Map<MethodSignature, Set<JvmEffect>>): String {
        val canonical =
            buildString {
                append("base=").append(DEFAULT.catalogSha256).append('\n')
                for ((sig, fx) in mergedExtra) {
                    append(sig.toString())
                        .append('\t')
                        .append(fx.map { it.name }.sorted().joinToString(","))
                        .append('\n')
                }
            }
        return Sha256.hexUtf8(canonical)
    }

    private fun loadCatalog(): SinkCatalogTable {
        val stream =
            SinkCatalog::class.java.getResourceAsStream(RESOURCE_PATH)
                ?: failCatalog("Missing sink catalog resource $RESOURCE_PATH")
        val rawBytes = stream.use { it.readAllBytes() }
        val catalogSha256 = Sha256.hex(rawBytes)
        val lines = String(rawBytes, StandardCharsets.UTF_8).lines()
        val exact = mutableListOf<CatalogEntry>()
        val openOptions = linkedSetOf<MethodSignature>()
        val randomAccess = linkedSetOf<MethodSignature>()
        val seenSignatures = HashSet<MethodSignature>()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isNotEmpty() && !line.startsWith("#")) {
                parseCatalogLine(line, exact, openOptions, randomAccess, seenSignatures)
            }
        }
        return SinkCatalogTable(exact, openOptions, randomAccess, catalogSha256)
    }

    private fun parseCatalogLine(
        line: String,
        exact: MutableList<CatalogEntry>,
        openOptions: MutableSet<MethodSignature>,
        randomAccess: MutableSet<MethodSignature>,
        seenSignatures: MutableSet<MethodSignature>,
    ) {
        val cols = line.split('\t')
        if (cols.size != COLUMN_COUNT) {
            failCatalog("Malformed sink catalog line: $line")
        }
        val sig = MethodSignature.parse(cols[1])
        if (!seenSignatures.add(sig)) {
            failCatalog("Duplicate sink catalog signature: $sig")
        }
        when (cols[0]) {
            "EXACT" -> exact.add(CatalogEntry(sig.owner, sig.name, sig.descriptor, parseEffects(cols[2])))
            "OPEN_OPTIONS" -> openOptions.add(sig)
            "RAF_MODE" -> randomAccess.add(sig)
            else -> failCatalog("Unknown sink catalog kind: ${cols[0]}")
        }
    }

    private fun failCatalog(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private fun parseEffects(column: String): Set<JvmEffect> =
        column
            .split(',')
            .map { name -> JvmEffect.valueOf(EFFECT_PREFIX + name.trim()) }
            .toSet()
}
