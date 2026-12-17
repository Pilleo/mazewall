package io.mazewall.sbob.schema

import io.mazewall.sbob.schema.internal.YamlSupport
import io.mazewall.sbob.schema.internal.invalidConfig
import io.mazewall.sbob.schema.internal.optionalMapList
import io.mazewall.sbob.schema.internal.optionalString
import io.mazewall.sbob.schema.internal.optionalStringList
import io.mazewall.sbob.schema.internal.requireString
import kotlinx.serialization.Serializable
import java.time.LocalDate
import java.time.format.DateTimeParseException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Build-time escape and native waiver configuration (`sbob-waivers.yaml`).
 */
@Serializable
public data class SbobWaivers(
    public val schemaVersion: String = SbobJvmProfile.SCHEMA_VERSION,
    public val waivers: List<WaiverEntry> = emptyList(),
) {
    /** Single caller-scoped escape or native summary waiver with optional UTC expiry date. */
    @Serializable
    public data class WaiverEntry(
        public val id: String,
        public val caller: String,
        public val escapeKind: EscapeKind,
        public val allowedTargets: List<String> = emptyList(),
        public val declaredEffects: Set<JvmEffect> = emptySet(),
        public val justification: String,
        public val expiresOnUtc: String? = null,
    ) {
        /** Returns true when this waiver is expired strictly after its [expiresOnUtc] date. */
        public fun isExpiredOn(referenceDate: LocalDate): Boolean {
            val rawDate = expiresOnUtc ?: return false
            val expiry = parseDateOrFail(rawDate, id)
            return referenceDate.isAfter(expiry)
        }
    }

    /** Encodes waiver configuration to deterministic YAML. */
    public fun toYaml(): String =
        YamlSupport.dumpYaml(
            linkedMapOf(
                "schemaVersion" to schemaVersion,
                "waivers" to waivers.map { waiver ->
                    val entry = linkedMapOf<String, Any?>(
                        "id" to waiver.id,
                        "caller" to waiver.caller,
                        "escapeKind" to waiver.escapeKind.name,
                        "allowedTargets" to waiver.allowedTargets,
                        "declaredEffects" to waiver.declaredEffects.map { it.name }.sorted(),
                        "justification" to waiver.justification,
                    )
                    waiver.expiresOnUtc?.let { entry["expiresOnUtc"] = it }
                    entry
                },
            ),
        )

    public companion object {
        /** Parses `sbob-waivers.yaml` with fail-closed validation of fields and effects. */
        public fun fromYaml(yaml: String): SbobWaivers {
            val root = YamlSupport.loadRootMap(yaml, "sbob-waivers.yaml")
            val entries = root.optionalMapList("waivers").map(::decodeEntry)
            return SbobWaivers(
                schemaVersion = root.requireString("schemaVersion", "sbob-waivers.yaml"),
                waivers = entries,
            )
        }

        private fun decodeEntry(entry: Map<String, Any?>): WaiverEntry {
            val id = entry.requireString("id", "waivers")
            val escapeKind = parseEscapeKind(entry.requireString("escapeKind", "waivers"))
            val effects = entry.optionalStringList("declaredEffects").map(::parseEffect).toSet()
            val expires = entry.optionalString("expiresOnUtc")
            if (expires != null) {
                parseDateOrFail(expires, id)
            }
            return WaiverEntry(
                id = id,
                caller = entry.requireString("caller", "waivers"),
                escapeKind = escapeKind,
                allowedTargets = entry.optionalStringList("allowedTargets"),
                declaredEffects = effects,
                justification = entry.requireString("justification", "waivers"),
                expiresOnUtc = expires,
            )
        }

        private fun parseEscapeKind(rawKind: String): EscapeKind =
            EscapeKind.entries.firstOrNull { it.name == rawKind }
                ?: throw invalidConfig("Unsupported escapeKind '$rawKind' in sbob-waivers.yaml")

        private fun parseEffect(name: String): JvmEffect =
            JvmEffect.entries.firstOrNull { it.name == name }
                ?: throw invalidConfig("Unsupported JvmEffect '$name' in sbob-waivers.yaml")

        private fun parseDateOrFail(
            rawDate: String,
            waiverId: String,
        ): LocalDate =
            try {
                LocalDate.parse(rawDate)
            } catch (ex: DateTimeParseException) {
                val detail = ex.message.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Invalid waiver '$waiverId' expiresOnUtc '$rawDate': $detail",
                    cause = ex,
                )
            }
    }
}
