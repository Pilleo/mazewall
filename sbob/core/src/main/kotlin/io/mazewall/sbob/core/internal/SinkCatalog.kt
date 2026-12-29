package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.Sha256
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Authoritative mapping from OpenJDK 25 standard-library sink signatures to coarse [JvmEffect] domains,
 * including special handling for read-only vs write-mutating NIO open options and `RandomAccessFile` modes.
 *
 * The table lives in the shared [RESOURCE_PATH] resource so GraalVM Path B (`:sbob:graalvm-feature`) consumes
 * byte-identical sink data.
 */
internal object SinkCatalog {
    /** Classpath resource holding the shared sink table. */
    const val RESOURCE_PATH: String = "/io/mazewall/sbob/core/jdk-sink-catalog.tsv"

    private const val COLUMN_COUNT = 3
    private const val EFFECT_PREFIX = "JVM_EFFECT_"

    data class CatalogEntry(
        val owner: String,
        val methodName: String,
        val descriptor: String,
        val effects: Set<JvmEffect>,
    )

    private class ParsedCatalog(
        val exact: List<CatalogEntry>,
        val openOptions: Set<MethodSignature>,
        val randomAccessModes: Set<MethodSignature>,
        val catalogSha256: String,
    )

    private val parsed: ParsedCatalog = loadCatalog()

    val catalogSha256: String = parsed.catalogSha256

    val allEntries: List<CatalogEntry> = parsed.exact

    val configurableChannelSinks: Set<MethodSignature> = parsed.openOptions

    val configurableRandomAccessFileSinks: Set<MethodSignature> = parsed.randomAccessModes

    val knownSinkOwners: Set<String> =
        buildSet {
            allEntries.forEach { add(it.owner) }
            configurableChannelSinks.forEach { add(it.owner) }
            configurableRandomAccessFileSinks.forEach { add(it.owner) }
        }

    private val exactLookup: Map<MethodSignature, Set<JvmEffect>> =
        allEntries.associate { MethodSignature(it.owner, it.methodName, it.descriptor) to it.effects }

    val tlsTriggerPrefixes: Set<String> = setOf(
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

    fun effectsForExactCall(sig: MethodSignature): Set<JvmEffect> = exactLookup[sig].orEmpty()

    fun isConfigurableOpenChannel(sig: MethodSignature): Boolean = sig in configurableChannelSinks

    fun isConfigurableRandomAccessFile(sig: MethodSignature): Boolean = sig in configurableRandomAccessFileSinks

    private fun loadCatalog(): ParsedCatalog {
        val stream =
            SinkCatalog::class.java.getResourceAsStream(RESOURCE_PATH)
                ?: throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Missing sink catalog resource $RESOURCE_PATH")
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
        return ParsedCatalog(exact, openOptions, randomAccess, catalogSha256)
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

    private fun failCatalog(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)

    private fun parseEffects(column: String): Set<JvmEffect> =
        column
            .split(',')
            .map { name -> JvmEffect.valueOf(EFFECT_PREFIX + name.trim()) }
            .toSet()
}
