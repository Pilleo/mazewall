package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayArtifactReport
import io.mazewall.sbob.core.XrayArtifactRole
import io.mazewall.sbob.core.XrayReport
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Deterministic, timestamp-free CycloneDX 1.5 JSON exporter embedding SBoB capability nutrition labels. */
internal object XrayCycloneDxExporter {
    private val sha256Regex = Regex("^[0-9a-f]{64}$")

    fun renderCycloneDxJson(report: XrayReport): String {
        val sortedArtifacts = report.artifacts.sortedWith(compareBy({ it.id }, { it.sha256 }))
        val doc =
            buildJsonObject {
                put("bomFormat", "CycloneDX")
                put("specVersion", "1.5")
                put("version", 1)
                put("metadata", buildMetadata(report))
                put(
                    "components",
                    buildJsonArray {
                        sortedArtifacts.forEach { add(buildComponent(it)) }
                    },
                )
            }
        return doc.toString()
    }

    private fun buildMetadata(report: XrayReport): JsonObject {
        val readiness = report.enforcementReadiness()
        val toolProps =
            buildJsonObject {
                put("type", "application")
                put("name", "mazewall-sbob-xray")
                report.analyzerVersion?.takeIf { it.isNotBlank() }?.let { put("version", it) }
            }
        val rootComponent =
            buildJsonObject {
                put("type", "application")
                put("name", report.subjectName)
            }
        val props =
            buildJsonArray {
                addProperty(this, "mazewall:sbob:completeness", report.completeness.name)
                addProperty(this, "mazewall:sbob:unanalyzedArtifactCount", report.unanalyzedArtifactCount.toString())
                addProperty(this, "mazewall:sbob:guaranteeGapCount", report.guaranteeGaps.size.toString())
                readiness.controls.forEach { status ->
                    addProperty(this, "mazewall:sbob:readiness:${status.control.name}", status.tier.name)
                }
            }
        return buildJsonObject {
            put(
                "tools",
                buildJsonObject {
                    put("components", buildJsonArray { add(toolProps) })
                },
            )
            put("component", rootComponent)
            put("properties", props)
        }
    }

    private fun buildComponent(art: XrayArtifactReport): JsonObject {
        val isApp = XrayArtifactRole.APP_ARCHIVE in art.roles
        val (group, name) = splitArtifactGroupAndName(art.id)
        val purl = buildMavenPurl(group, name, art.version)
        val props = buildComponentProperties(art)
        return buildJsonObject {
            put("type", if (isApp) "application" else "library")
            put("bom-ref", art.id)
            group?.let { put("group", it) }
            put("name", name)
            art.version?.takeIf { it.isNotBlank() }?.let { put("version", it) }
            purl?.let { put("purl", it) }
            if (sha256Regex.matches(art.sha256)) {
                put(
                    "hashes",
                    buildJsonArray {
                        addJsonObject {
                            put("alg", "SHA-256")
                            put("content", art.sha256)
                        }
                    },
                )
            }
            if (props.isNotEmpty()) {
                put("properties", props)
            }
        }
    }

    private fun buildComponentProperties(art: XrayArtifactReport): JsonArray =
        buildJsonArray {
            art.roles
                .map { it.name }
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:role", it) }
            art.effects
                .map { it.name }
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:effect", it) }
            art.clinitEffects
                .map { it.name }
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:clinitEffect", it) }
            art.appReachableEffects
                .map { it.name }
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:appReachableEffect", it) }
            art.riskFlags
                .map { it.name }
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:riskFlag", it) }
            art.envVars
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:envVar", it) }
            if (art.readsFullEnv) addProperty(this, "mazewall:sbob:readsFullEnv", "true")
            if (art.hasDynamicEnv) addProperty(this, "mazewall:sbob:hasDynamicEnv", "true")
            if (art.requiresNativeAccess) addProperty(this, "mazewall:sbob:requiresNativeAccess", "true")
            art.bundledNativeLibraries
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:nativeLibrary", it) }
            art.guaranteeGapCodes
                .map { it.name }
                .distinct()
                .sorted()
                .forEach { addProperty(this, "mazewall:sbob:guaranteeGapCode", it) }
        }

    private fun splitArtifactGroupAndName(id: String): Pair<String?, String> {
        val base = id.substringBefore('@')
        val colonIdx = base.indexOf(':')
        if (colonIdx <= 0 || colonIdx == base.lastIndex) return null to id
        val group = base.substring(0, colonIdx)
        val rest = base.substring(colonIdx + 1)
        if (':' in rest) return null to id
        return group to rest
    }

    private fun buildMavenPurl(
        group: String?,
        name: String,
        version: String?,
    ): String? {
        if (group.isNullOrBlank() || version.isNullOrBlank()) return null
        if (version.endsWith("-SNAPSHOT", ignoreCase = true)) return null
        return try {
            val valid = GavCoordinate(groupId = group, artifactId = name, version = version)
            val encGroup = urlEncodePurl(valid.groupId)
            val encName = urlEncodePurl(valid.artifactId)
            val encVersion = urlEncodePurl(valid.version)
            "pkg:maven/$encGroup/$encName@$encVersion"
        } catch (_: io.mazewall.sbob.schema.SbobFailureException) {
            null
        }
    }

    private fun urlEncodePurl(raw: String): String = URLEncoder.encode(raw, StandardCharsets.UTF_8).replace("+", "%20")

    private fun addProperty(
        array: kotlinx.serialization.json.JsonArrayBuilder,
        name: String,
        value: String,
    ) {
        array.addJsonObject {
            put("name", name)
            put("value", value)
        }
    }
}
