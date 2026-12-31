package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayArtifactReport
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayImageContext
import dev.mazewall.sbob.core.XrayReachability
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayWitness
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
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

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Strict, bounded, reflection-free JSON parser for [XrayReport] lockfiles. */
internal object XrayReportJsonCodec {
    private const val MAX_JSON_BYTES: Long = 32L * 1024L * 1024L
    private const val UTF8_MAX_1BYTE = 0x7F
    private const val UTF8_MAX_2BYTE = 0x7FF
    private const val UTF8_3BYTE_LEN = 3L
    private const val UTF8_4BYTE_LEN = 4L

    fun readPath(path: Path): XrayReport {
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                invalidInput("Missing X-Ray JSON file: $path")
            } catch (ex: IOException) {
                invalidInput("Failed to stat X-Ray JSON file '$path': ${ex.message.orEmpty()}", ex)
            }
        if (attrs.isSymbolicLink) {
            invalidInput("Refusing symlink X-Ray JSON file: $path")
        }
        if (!attrs.isRegularFile) {
            invalidInput("Missing X-Ray JSON file: $path")
        }
        if (attrs.size() > MAX_JSON_BYTES) {
            invalidInput("X-Ray JSON file '$path' (${attrs.size()} bytes) exceeds limit ($MAX_JSON_BYTES bytes)")
        }
        val bytes =
            try {
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                    input.readNBytes((MAX_JSON_BYTES + 1L).toInt())
                }
            } catch (ex: IOException) {
                invalidInput("Failed to read X-Ray JSON file '$path': ${ex.message.orEmpty()}", ex)
            }
        if (bytes.size.toLong() > MAX_JSON_BYTES) {
            invalidInput("X-Ray JSON file '$path' exceeds limit ($MAX_JSON_BYTES bytes)")
        }
        val text =
            try {
                StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString()
            } catch (ex: CharacterCodingException) {
                invalidInput("Failed to read X-Ray JSON file '$path': ${ex.message.orEmpty()}", ex)
            }
        return parse(text)
    }

    fun parse(json: String): XrayReport {
        val byteLen = utf8ByteLengthBounded(json, MAX_JSON_BYTES)
        if (byteLen > MAX_JSON_BYTES) {
            invalidInput("X-Ray JSON payload ($byteLen bytes) exceeds limit ($MAX_JSON_BYTES bytes)")
        }
        val element =
            try {
                Json.parseToJsonElement(json)
            } catch (ex: SerializationException) {
                invalidInput("Malformed X-Ray JSON: ${ex.message.orEmpty()}", ex)
            } catch (ex: IllegalArgumentException) {
                invalidInput("Malformed X-Ray JSON: ${ex.message.orEmpty()}", ex)
            }
        val root = element as? JsonObject ?: invalidInput("X-Ray JSON root must be an object")
        return decodeReport(root)
    }

    private fun decodeReport(obj: JsonObject): XrayReport {
        val subjectName = reqString(obj, "subjectName", "report")
        val completeness = reqEnum<XrayCompleteness>(obj, "completeness", "report")
        val analyzerVersion = optString(obj, "analyzerVersion", "report")
        val catalogSha256 = optString(obj, "catalogSha256", "report")
        val appPackagePrefixes =
            optStringList(obj, "appPackagePrefixes", "report").onEach { prefix ->
                validateAppPackagePrefix(prefix)
            }
        val unanalyzedCount = optNonNegativeIntOrDefault(obj, "unanalyzedArtifactCount", "report", 0)
        val imageContext = optObject(obj, "imageContext", "report")?.let(::decodeImageContext)
        val gaps = reqArray(obj, "guaranteeGaps", "report").mapIndexed { idx, el -> decodeGap(asObj(el, "guaranteeGaps[$idx]"), "guaranteeGaps[$idx]") }
        val artifacts = reqArray(obj, "artifacts", "report").mapIndexed { idx, el -> decodeArtifact(asObj(el, "artifacts[$idx]"), "artifacts[$idx]") }
        validateEnforcementReadiness(obj)
        val seenIds = HashSet<String>(artifacts.size)
        for (artifact in artifacts) {
            if (!seenIds.add(artifact.id)) {
                invalidInput("Duplicate artifact id '${artifact.id}' in X-Ray JSON report")
            }
        }
        return XrayReport(
            subjectName = subjectName,
            completeness = completeness,
            imageContext = imageContext,
            artifacts = artifacts,
            unanalyzedArtifactCount = unanalyzedCount,
            guaranteeGaps = gaps,
            analyzerVersion = analyzerVersion,
            catalogSha256 = catalogSha256,
            appPackagePrefixes = appPackagePrefixes,
        )
    }

    private val allowedReadinessKeys = setOf("runsAsRootAdvisory", "controls")
    private val allowedReadinessControlKeys =
        setOf(
            "control",
            "tier",
            "rank",
            "blockingArtifacts",
            "appReachableBlockingArtifacts",
            "jarOnlyBlockingArtifacts",
            "clinitBlockerCount",
            "nonClinitBlockerCount",
            "caveats",
            "rationale",
        )

    /** Validates optional `enforcementReadiness` payload strictly; runtime `XrayReport.enforcementReadiness()` recomputes authoritatively. */
    private fun validateEnforcementReadiness(obj: JsonObject) {
        if ("enforcementReadiness" !in obj) return
        val raw = obj["enforcementReadiness"]
        if (raw is JsonNull || raw !is JsonObject) {
            invalidInput("Field 'report.enforcementReadiness' must be a JSON object (null is not permitted)")
        }
        raw.keys.firstOrNull { it !in allowedReadinessKeys }?.let { unknown ->
            invalidInput("Unknown field 'report.enforcementReadiness.$unknown'")
        }
        validateRunsAsRootAdvisory(raw)
        if ("controls" !in raw) {
            invalidInput("Missing required array field 'report.enforcementReadiness.controls'")
        }
        val controlsRaw = raw["controls"]
        val controls = controlsRaw as? JsonArray ?: invalidInput("Expected JSON array at 'report.enforcementReadiness.controls'")
        val seenControls = HashSet<dev.mazewall.sbob.core.EnforcementControl>()
        controls.forEachIndexed { idx, el ->
            val ctrl = validateReadinessControl(asObj(el, "report.enforcementReadiness.controls[$idx]"), "report.enforcementReadiness.controls[$idx]")
            if (!seenControls.add(ctrl)) {
                invalidInput("Duplicate enforcement readiness control '${ctrl.name}' at 'report.enforcementReadiness.controls[$idx]'")
            }
        }
        val missing = dev.mazewall.sbob.core.EnforcementControl.entries
            .filter { it !in seenControls }
        if (missing.isNotEmpty()) {
            invalidInput("Missing enforcement readiness control(s) ${missing.map { it.name }} in 'report.enforcementReadiness.controls'")
        }
    }

    private fun validateRunsAsRootAdvisory(readinessObj: JsonObject) {
        if ("runsAsRootAdvisory" !in readinessObj) return
        val adv = readinessObj["runsAsRootAdvisory"]
        if (adv is JsonNull) return
        val prim = adv as? JsonPrimitive ?: invalidInput("Expected JSON boolean or null at 'report.enforcementReadiness.runsAsRootAdvisory'")
        if (prim.isString || prim.booleanOrNull == null) {
            invalidInput("Expected JSON boolean or null at 'report.enforcementReadiness.runsAsRootAdvisory'")
        }
    }

    private fun validateReadinessControl(
        ctrl: JsonObject,
        ctx: String,
    ): dev.mazewall.sbob.core.EnforcementControl {
        ctrl.keys.firstOrNull { it !in allowedReadinessControlKeys }?.let { unknown ->
            invalidInput("Unknown field '$ctx.$unknown'")
        }
        val control = reqEnum<dev.mazewall.sbob.core.EnforcementControl>(ctrl, "control", ctx)
        val tier = reqEnum<dev.mazewall.sbob.core.ControlReadinessTier>(ctrl, "tier", ctx)
        if ("rank" in ctrl) {
            val rank = reqNonNegativeInt(ctrl, "rank", ctx)
            if (rank != tier.rank) {
                invalidInput("Mismatched readiness rank $rank for tier ${tier.name} (expected ${tier.rank}) at '$ctx.rank'")
            }
        }
        val _ = reqStrictStringList(ctrl, "blockingArtifacts", ctx)
        if ("appReachableBlockingArtifacts" in ctrl) {
            val _ = reqStrictStringList(ctrl, "appReachableBlockingArtifacts", ctx)
        }
        if ("jarOnlyBlockingArtifacts" in ctrl) {
            val _ = reqStrictStringList(ctrl, "jarOnlyBlockingArtifacts", ctx)
        }
        val _ = reqNonNegativeInt(ctrl, "clinitBlockerCount", ctx)
        val _ = reqNonNegativeInt(ctrl, "nonClinitBlockerCount", ctx)
        val _ = reqStrictStringList(ctrl, "caveats", ctx)
        val _ = reqString(ctrl, "rationale", ctx)
        return control
    }

    private fun reqNonNegativeInt(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): Int {
        val raw = obj[key] ?: invalidInput("Missing required integer field '$ctx.$key'")
        val prim = raw as? JsonPrimitive ?: invalidInput("Expected JSON integer at '$ctx.$key'")
        if (prim.isString) invalidInput("Expected JSON integer at '$ctx.$key'")
        val value = prim.intOrNull ?: invalidInput("Expected JSON integer at '$ctx.$key'")
        if (value < 0) invalidInput("Expected non-negative integer at '$ctx.$key' (got $value)")
        return value
    }

    private fun reqStrictStringList(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): List<String> {
        val raw = obj[key] ?: invalidInput("Missing required array field '$ctx.$key'")
        val arr = raw as? JsonArray ?: invalidInput("Expected JSON array at '$ctx.$key'")
        return arr.mapIndexed { idx, el ->
            val prim = el as? JsonPrimitive ?: invalidInput("Expected JSON string at '$ctx.$key[$idx]'")
            if (!prim.isString) invalidInput("Expected JSON string at '$ctx.$key[$idx]'")
            prim.content
        }
    }

    private fun decodeImageContext(obj: JsonObject): XrayImageContext =
        XrayImageContext(
            imageFormat = reqString(obj, "imageFormat", "imageContext"),
            platform = optString(obj, "platform", "imageContext"),
            imageDigest = optString(obj, "imageDigest", "imageContext"),
            detectedJdkFeature = optPositiveInt(obj, "detectedJdkFeature", "imageContext"),
            user = optString(obj, "user", "imageContext"),
            runsAsRoot = optBooleanOrDefault(obj, "runsAsRoot", "imageContext", false),
            entrypoint = optStringList(obj, "entrypoint", "imageContext"),
            cmd = optStringList(obj, "cmd", "imageContext"),
            shellWrappedEntrypoint = optBooleanOrDefault(obj, "shellWrappedEntrypoint", "imageContext", false),
            envVarNames = optStringList(obj, "envVarNames", "imageContext"),
            detectedJvmFlags = optStringList(obj, "detectedJvmFlags", "imageContext"),
            skippedJdkRoots = optStringList(obj, "skippedJdkRoots", "imageContext"),
            nonJvmFileCount = optNonNegativeIntOrDefault(obj, "nonJvmFileCount", "imageContext", 0),
        )

    private fun decodeGap(
        obj: JsonObject,
        ctx: String,
    ): XrayGuaranteeGap =
        XrayGuaranteeGap(
            code = reqEnum(obj, "code", ctx),
            severity = reqEnum(obj, "severity", ctx),
            subject = reqString(obj, "subject", ctx),
            why = reqString(obj, "why", ctx),
            whatCannotBeGuaranteed = reqString(obj, "whatCannotBeGuaranteed", ctx),
            sampleWitnesses = optStringList(obj, "sampleWitnesses", ctx),
        )

    private fun decodeArtifact(
        obj: JsonObject,
        ctx: String,
    ): XrayArtifactReport =
        XrayArtifactReport(
            id = reqString(obj, "id", ctx),
            version = optString(obj, "version", ctx),
            sha256 = reqString(obj, "sha256", ctx),
            location = reqString(obj, "location", ctx),
            embeddedCoordinates = optStringList(obj, "embeddedCoordinates", ctx),
            roles = optEnumList(obj, "roles", ctx),
            effects = optEnumList(obj, "effects", ctx),
            clinitEffects = optEnumList(obj, "clinitEffects", ctx),
            envVars = optStringList(obj, "envVars", ctx),
            readsFullEnv = optBooleanOrDefault(obj, "readsFullEnv", ctx, false),
            hasDynamicEnv = optBooleanOrDefault(obj, "hasDynamicEnv", ctx, false),
            systemProperties = optStringList(obj, "systemProperties", ctx),
            readsFullSysProps = optBooleanOrDefault(obj, "readsFullSysProps", ctx, false),
            hasDynamicSysProp = optBooleanOrDefault(obj, "hasDynamicSysProp", ctx, false),
            requiresNativeAccess = optBooleanOrDefault(obj, "requiresNativeAccess", ctx, false),
            bundledNativeLibraries = optStringList(obj, "bundledNativeLibraries", ctx),
            riskFlags = optEnumList(obj, "riskFlags", ctx),
            referencedHighImpactArtifacts = optStringList(obj, "referencedHighImpactArtifacts", ctx),
            guaranteeGapCodes = optEnumList(obj, "guaranteeGapCodes", ctx),
            witnesses = optArray(obj, "witnesses", ctx)?.mapIndexed { idx, el -> decodeWitness(asObj(el, "$ctx.witnesses[$idx]"), "$ctx.witnesses[$idx]") }.orEmpty(),
            appReachableEffects = optEnumList<JvmEffect>(obj, "appReachableEffects", ctx).toSortedSet(),
        )

    private fun decodeWitness(
        obj: JsonObject,
        ctx: String,
    ): XrayWitness {
        val sourceFile =
            optString(obj, "sourceFile", ctx)?.also { raw ->
                if (!XrayReportRenderer.isSafeSourceFileName(raw)) {
                    invalidInput("Invalid sourceFile '$raw' at '$ctx.sourceFile'")
                }
            }
        val lineNumber = optPositiveInt(obj, "lineNumber", ctx)
        val reachability = optEnum<XrayReachability>(obj, "reachability", ctx)
        val callChain = optStringList(obj, "callChain", ctx)
        val callChainLocations = optNullableStringList(obj, "callChainLocations", ctx)
        if (callChainLocations.isNotEmpty() && callChainLocations.size != callChain.size) {
            invalidInput(
                "Mismatched callChainLocations length (${callChainLocations.size}) for callChain (${callChain.size}) at '$ctx.callChainLocations'",
            )
        }
        return XrayWitness(
            category = reqString(obj, "category", ctx),
            caller = reqString(obj, "caller", ctx),
            detail = reqString(obj, "detail", ctx),
            callChain = callChain,
            sourceFile = sourceFile,
            lineNumber = lineNumber,
            reachability = reachability,
            callChainLocations = callChainLocations,
        )
    }

    private fun asObj(
        el: JsonElement,
        ctx: String,
    ): JsonObject = el as? JsonObject ?: invalidInput("Expected JSON object at $ctx")

    private fun optObject(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): JsonObject? {
        val raw = obj[key] ?: return null
        return if (raw is JsonNull) null else asObj(raw, "$ctx.$key")
    }

    private fun reqArray(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): JsonArray = optArray(obj, key, ctx) ?: invalidInput("Missing required array field '$ctx.$key'")

    private fun optArray(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): JsonArray? {
        val raw = obj[key] ?: return null
        if (raw is JsonNull) return null
        return raw as? JsonArray ?: invalidInput("Expected JSON array at '$ctx.$key'")
    }

    private fun reqString(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): String = optString(obj, key, ctx) ?: invalidInput("Missing required string field '$ctx.$key'")

    private fun optString(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): String? {
        val raw = obj[key] ?: return null
        if (raw is JsonNull) return null
        val prim = raw as? JsonPrimitive ?: invalidInput("Expected JSON string at '$ctx.$key'")
        if (!prim.isString) invalidInput("Expected JSON string at '$ctx.$key'")
        return prim.content
    }

    private fun optBooleanOrDefault(
        obj: JsonObject,
        key: String,
        ctx: String,
        default: Boolean,
    ): Boolean {
        val raw = obj[key] ?: return default
        val prim = raw as? JsonPrimitive ?: invalidInput("Expected JSON boolean at '$ctx.$key'")
        if (prim.isString) invalidInput("Expected JSON boolean at '$ctx.$key'")
        return prim.booleanOrNull ?: invalidInput("Expected JSON boolean at '$ctx.$key'")
    }

    private fun optNonNegativeIntOrDefault(
        obj: JsonObject,
        key: String,
        ctx: String,
        default: Int,
    ): Int {
        val raw = obj[key] ?: return default
        val prim = raw as? JsonPrimitive ?: invalidInput("Expected JSON integer at '$ctx.$key'")
        if (prim.isString) invalidInput("Expected JSON integer at '$ctx.$key'")
        val value = prim.intOrNull ?: invalidInput("Expected JSON integer at '$ctx.$key'")
        if (value < 0) invalidInput("Expected non-negative integer at '$ctx.$key' (got $value)")
        return value
    }

    private fun optPositiveInt(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): Int? {
        val raw = obj[key] ?: return null
        if (raw is JsonNull) return null
        val prim = raw as? JsonPrimitive ?: invalidInput("Expected JSON integer at '$ctx.$key'")
        if (prim.isString) invalidInput("Expected JSON integer at '$ctx.$key'")
        val value = prim.intOrNull ?: invalidInput("Expected JSON integer at '$ctx.$key'")
        if (value <= 0) invalidInput("Expected positive integer at '$ctx.$key' (got $value)")
        return value
    }

    internal fun utf8ByteLengthBounded(
        text: String,
        limit: Long,
    ): Long {
        if (text.length.toLong() > limit) return text.length.toLong()
        var bytes = 0L
        var i = 0
        while (i < text.length) {
            val ch = text[i]
            when {
                ch.code <= UTF8_MAX_1BYTE -> bytes += 1L
                ch.code <= UTF8_MAX_2BYTE -> bytes += 2L
                Character.isHighSurrogate(ch) && i + 1 < text.length && Character.isLowSurrogate(text[i + 1]) -> {
                    bytes += UTF8_4BYTE_LEN
                    i++
                }
                else -> bytes += UTF8_3BYTE_LEN
            }
            if (bytes > limit) return bytes
            i++
        }
        return bytes
    }

    private fun optStringList(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): List<String> =
        optArray(obj, key, ctx)
            ?.mapIndexed { idx, el ->
            val prim = el as? JsonPrimitive ?: invalidInput("Expected JSON string at '$ctx.$key[$idx]'")
            if (!prim.isString) invalidInput("Expected JSON string at '$ctx.$key[$idx]'")
            prim.content
        }.orEmpty()

    private fun optNullableStringList(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): List<String?> =
        optArray(obj, key, ctx)
            ?.mapIndexed { idx, el ->
            when (el) {
                is JsonNull -> null
                is JsonPrimitive -> {
                    if (!el.isString) invalidInput("Expected JSON string or null at '$ctx.$key[$idx]'")
                    val value = el.content
                    if (parseValidatedSourceLocation(value) == null) {
                        invalidInput("Invalid source location '$value' at '$ctx.$key[$idx]'")
                    }
                    value
                }
                is JsonObject, is JsonArray -> invalidInput("Expected JSON string or null at '$ctx.$key[$idx]'")
            }
        }.orEmpty()

    private inline fun <reified E : Enum<E>> optEnum(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): E? = optString(obj, key, ctx)?.let { value -> parseEnum(value, "$ctx.$key") }

    private inline fun <reified E : Enum<E>> reqEnum(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): E = parseEnum(reqString(obj, key, ctx), "$ctx.$key")

    private inline fun <reified E : Enum<E>> optEnumList(
        obj: JsonObject,
        key: String,
        ctx: String,
    ): List<E> = optStringList(obj, key, ctx).mapIndexed { idx, value -> parseEnum(value, "$ctx.$key[$idx]") }

    private inline fun <reified E : Enum<E>> parseEnum(
        value: String,
        ctx: String,
    ): E = enumValues<E>().firstOrNull { it.name == value } ?: invalidInput("Unknown ${E::class.simpleName ?: "enum"} value '$value' at '$ctx'")

    private fun validateAppPackagePrefix(raw: String) {
        val hasUnsafeChars =
            raw.isBlank() ||
                raw.trim() != raw ||
                raw.any(MarkdownSanitizer::isControlOrBidiChar) ||
                raw.any(Char::isWhitespace) ||
                '\\' in raw
        if (hasUnsafeChars) {
            invalidInput("Invalid appPackagePrefixes entry '$raw' at 'report.appPackagePrefixes'")
        }
        val rawSegments = raw.trimEnd('/').split('/')
        val slashed = raw.replace('.', '/')
        val withoutTrailing = slashed.trimEnd('/')
        val invalidSegments =
            slashed.startsWith('/') ||
                withoutTrailing.isEmpty() ||
                rawSegments.any { it == "." || it == ".." } ||
                withoutTrailing.split('/').any { it.isEmpty() || it == "." || it == ".." }
        if (invalidSegments) {
            invalidInput("Invalid appPackagePrefixes entry '$raw' at 'report.appPackagePrefixes'")
        }
    }

    private fun invalidInput(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, message, cause = cause)
}
