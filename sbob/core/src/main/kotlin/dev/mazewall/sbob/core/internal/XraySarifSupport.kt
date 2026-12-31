package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayReachability
import dev.mazewall.sbob.core.XrayRiskFlag
import dev.mazewall.sbob.core.XrayWitness
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.Sha256
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-xray-diff.md

internal data class SarifFinding(
    val ruleId: String,
    val level: String,
    val subject: String,
    val message: String,
    val startLine: Int? = null,
    val fingerprintSeed: String = "$ruleId\n$subject\n$message",
)

internal data class ResolvedSarifLocation(
    val uri: String,
    val startLine: Int?,
    val witnessKey: String?,
)

/** Shared SARIF 2.1.0 document rendering, URI encoding, and witness-location resolution for X-Ray reports and diffs. */
internal object XraySarifSupport {
    const val GUARANTEE_DISCLAIMER =
        "NO ESCALATION does not mean guaranteed safe; offline static bytecode analysis cannot prove absence of dynamic, reflective, native, or non-JVM behavior."
    const val CONFINEMENT_NOTE =
        "Enforce hard OS boundaries at the Linux kernel with MazeWall (ProcessLockdown / MazewallProcess / Portals)."
    const val NOTIFICATION_STATIC_LIMITATIONS = "SBOB_XRAY_STATIC_LIMITATIONS"

    private const val SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
    private const val SARIF_VERSION = "2.1.0"
    private const val INFORMATION_URI = "https://github.com/Pilleo/mazewall"
    private const val HEX_DIGITS = "0123456789ABCDEF"
    private const val BYTE_MASK = 0xFF
    private const val NIBBLE_SHIFT = 4
    private const val NIBBLE_MASK = 0x0F

    val nativeWitnessCategories: Set<String> =
        setOf(
            XrayRiskFlag.NATIVE_OR_FFI_CODE.name,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD.name,
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL.name,
        )
    val envWitnessCategories: Set<String> =
        setOf(
            XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name,
            XrayRiskFlag.ENV_AND_EXEC_PAIR.name,
        )
    val highImpactWitnessCategories: Set<String> = XrayRiskFlag.entries.mapTo(HashSet()) { it.name }
    val privilegedRoles: Set<XrayArtifactRole> =
        setOf(
            XrayArtifactRole.JVM_AGENT,
            XrayArtifactRole.ANNOTATION_PROCESSOR,
            XrayArtifactRole.GRADLE_PLUGIN,
            XrayArtifactRole.MAVEN_PLUGIN,
        )

    fun renderDocument(
        driverName: String,
        ruleDescriptions: Map<String, String>,
        findings: List<SarifFinding>,
        properties: JsonObject,
        notifications: List<Pair<String, String>>,
    ): String {
        val ruleIds = findings.map { it.ruleId }.distinct()
        return buildJsonObject {
            put("\$schema", SARIF_SCHEMA_URI)
            put("version", SARIF_VERSION)
            putJsonArray("runs") {
                addJsonObject {
                    putJsonObject("tool") {
                        putJsonObject("driver") {
                            put("name", driverName)
                            put("informationUri", INFORMATION_URI)
                            putJsonArray("rules") {
                                ruleIds.forEach { id ->
                                    addJsonObject {
                                        put("id", id)
                                        putJsonObject("shortDescription") { put("text", ruleDescriptions[id].orEmpty()) }
                                    }
                                }
                            }
                        }
                    }
                    put("properties", properties)
                    putJsonArray("invocations") {
                        addJsonObject {
                            put("executionSuccessful", true)
                            putJsonArray("toolExecutionNotifications") {
                                notifications.forEach { (id, text) ->
                                    addJsonObject {
                                        put("level", "note")
                                        putJsonObject("descriptor") { put("id", id) }
                                        putJsonObject("message") { put("text", MarkdownSanitizer.sanitizeTerminal(text)) }
                                    }
                                }
                            }
                        }
                    }
                    putJsonArray("results") {
                        findings.forEach { f ->
                            addJsonObject {
                                put("ruleId", f.ruleId)
                                put("level", f.level)
                                putJsonObject("message") { put("text", MarkdownSanitizer.sanitizeTerminal(f.message)) }
                                putJsonObject("partialFingerprints") { put("sbobXrayFindingV1", Sha256.hexUtf8(f.fingerprintSeed)) }
                                putJsonArray("locations") {
                                    addJsonObject {
                                        putJsonObject("physicalLocation") {
                                            putJsonObject("artifactLocation") { put("uri", toSarifUri(f.subject)) }
                                            f.startLine?.let { line -> putJsonObject("region") { put("startLine", line) } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }.toString()
    }

    fun toSarifUri(subject: String): String {
        val raw =
            when (subject) {
                "<scan>" -> "sbob-xray/scan"
                "<image>" -> "sbob-xray/image"
                else -> subject.trimStart('/').ifEmpty { "sbob-xray/unknown" }
            }
        return percentEncodeSarifUri(raw, BYTE_MASK, HEX_DIGITS, NIBBLE_SHIFT, NIBBLE_MASK)
    }

    fun normalizeAppPrefixesForMatch(rawPrefixes: List<String>): List<String> =
        rawPrefixes.mapNotNull { raw ->
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.any(MarkdownSanitizer::isControlOrBidiChar)) {
                null
            } else {
                val slashed = trimmed.replace('.', '/').trimEnd('/')
                if (slashed.isEmpty() || slashed.startsWith('/')) null else "$slashed/"
            }
        }

    fun resolveWitnessLocation(
        witnesses: List<XrayWitness>,
        fallbackLocation: String,
        preferredCategories: Set<String>?,
        appPrefixes: List<String>,
    ): ResolvedSarifLocation {
        val candidates =
            if (preferredCategories == null) {
                witnesses.filter { it.category in highImpactWitnessCategories } +
                    witnesses.filterNot { it.category in highImpactWitnessCategories }
            } else {
                witnesses.filter { it.category in preferredCategories }
            }
        val appLoc = if (appPrefixes.isEmpty()) null else candidates.firstNotNullOfOrNull { resolveDeepestAppFrame(it, appPrefixes) }
        val fb = candidates.firstOrNull { it.sourceFile != null && (it.lineNumber ?: 0) >= 1 && XrayReportRenderer.isSafeSourceFileName(it.sourceFile) }
        return appLoc
            ?: fb?.let { ResolvedSarifLocation(deriveSourceUri(it.caller, requireNotNull(it.sourceFile)), it.lineNumber, witnessFingerprintKey(it)) }
            ?: ResolvedSarifLocation(fallbackLocation, startLine = null, witnessKey = null)
    }

    private fun witnessFingerprintKey(witness: XrayWitness): String = "${witness.category}\u0000${witness.caller}\u0000${witness.detail}"

    private fun resolveDeepestAppFrame(
        witness: XrayWitness,
        appPrefixes: List<String>,
    ): ResolvedSarifLocation? {
        val chain = witness.callChain
        val locs = witness.callChainLocations
        val eligible = witness.reachability == XrayReachability.APP_REACHABLE && chain.isNotEmpty() && chain.size == locs.size
        if (!eligible) return null
        return (chain.lastIndex downTo 0).firstNotNullOfOrNull { idx ->
            val frame = chain[idx]
            val owner = frame.substringBefore('#')
            val rawLoc = locs[idx]
            val parsed = if (rawLoc != null && appPrefixes.any(owner::startsWith)) parseValidatedSourceLocation(rawLoc) else null
            val line = parsed?.second
            if (parsed != null && line != null) {
                ResolvedSarifLocation(uri = deriveSourceUri(frame, parsed.first), startLine = line, witnessKey = witnessFingerprintKey(witness))
            } else {
                null
            }
        }
    }

    private fun deriveSourceUri(
        caller: String,
        safeSource: String,
    ): String {
        val owner = caller.substringBefore('#')
        if ('/' !in owner) return safeSource
        val pkgPath = owner.substringBeforeLast('/')
        val safePkg =
            pkgPath.isNotEmpty() &&
                '\\' !in pkgPath &&
                pkgPath.split('/').all { seg ->
                    seg.isNotEmpty() && seg != "." && seg != ".." && seg.none(MarkdownSanitizer::isControlOrBidiChar)
                }
        return if (safePkg) "$pkgPath/$safeSource" else safeSource
    }
}

internal fun percentEncodeSarifUri(
    raw: String,
    byteMask: Int = 0xFF,
    hexDigits: String = "0123456789ABCDEF",
    nibbleShift: Int = 4,
    nibbleMask: Int = 0x0F,
): String {
    val bytes = raw.toByteArray(StandardCharsets.UTF_8)
    return buildString(bytes.size) {
        for (b in bytes) {
            val c = b.toInt() and byteMask
            val safe =
                c in 'A'.code..'Z'.code ||
                    c in 'a'.code..'z'.code ||
                    c in '0'.code..'9'.code ||
                    c == '-'.code ||
                    c == '.'.code ||
                    c == '_'.code ||
                    c == '~'.code ||
                    c == '/'.code
            if (safe) {
                append(c.toChar())
            } else {
                append('%')
                append(hexDigits[c ushr nibbleShift])
                append(hexDigits[c and nibbleMask])
            }
        }
    }
}
