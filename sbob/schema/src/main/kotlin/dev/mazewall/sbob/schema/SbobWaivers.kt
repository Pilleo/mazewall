package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.YamlSupport
import dev.mazewall.sbob.schema.internal.invalidConfig
import dev.mazewall.sbob.schema.internal.optionalMapList
import dev.mazewall.sbob.schema.internal.optionalString
import dev.mazewall.sbob.schema.internal.optionalStringList
import dev.mazewall.sbob.schema.internal.requireString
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
    init {
        val seenIds = HashSet<String>(waivers.size)
        val seenExactKeys = HashSet<Pair<EscapeKind, String>>(waivers.size)
        for (entry in waivers) {
            requireConfig(entry.id.isNotBlank()) {
                "Waiver id must not be blank in sbob-waivers.yaml"
            }
            requireConfig(seenIds.add(entry.id)) {
                "Duplicate waiver id '${entry.id}' in sbob-waivers.yaml"
            }
            if (!entry.isWildcard) {
                requireConfig(seenExactKeys.add(entry.escapeKind to entry.caller)) {
                    "Duplicate exact waiver for (${entry.escapeKind.name}, '${entry.caller}') in sbob-waivers.yaml"
                }
            }
        }
    }

    /**
     * Single caller-scoped escape or native summary waiver with optional UTC expiry date.
     *
     * For [EscapeKind.JNI_NATIVE_SUMMARY] waivers, [caller] may be an exact method signature
     * (`owner#name(desc)ret`), a class-wide pattern (`owner#*`), or a package prefix (`pkg/sub/` + `**`).
     * Prefix patterns must name at least two package segments and carry a non-blank [justification].
     * Other escape kinds accept exact method signatures only.
     */
    @Serializable
    public data class WaiverEntry(
        public val id: String,
        public val caller: String,
        public val escapeKind: EscapeKind,
        public val allowedTargets: List<String> = emptyList(),
        public val declaredEffects: Set<JvmEffect> = emptySet(),
        public val justification: String,
        public val expiresOnUtc: String? = null,
        /** Optional steady-state (Pass B) effect subset; `null` means [declaredEffects] apply in both phases. */
        public val steadyStateEffects: Set<JvmEffect>? = null,
        /** Optional JVM internal class name to pre-initialize during phase 0 when this waiver applies. */
        public val phase0PreInitClass: String? = null,
    ) {
        init {
            validateCallerPattern()
            validateScopeWaiverFields()
            val steady = steadyStateEffects
            if (steady != null && !declaredEffects.containsAll(steady)) {
                throw invalidConfig(
                    "Waiver '$id' steadyStateEffects ${(steady - declaredEffects).map { it.name }.sorted()} " +
                        "are not a subset of declaredEffects",
                )
            }
        }

        /** Returns true when this waiver is expired strictly after its [expiresOnUtc] date. */
        public fun isExpiredOn(referenceDate: LocalDate): Boolean {
            val rawDate = expiresOnUtc ?: return false
            val expiry = parseDateOrFail(rawDate, id)
            return referenceDate.isAfter(expiry)
        }

        /** True when [caller] is a class-wide (`owner#*`) or package-prefix (`pkg/` + `**`) pattern. */
        public val isWildcard: Boolean
            get() = caller.endsWith(CLASS_WILDCARD_SUFFIX) || caller.endsWith(PREFIX_WILDCARD_SUFFIX)

        /** Returns true when [methodSignature] (`owner#name(desc)ret`) is covered by this waiver's [caller]. */
        public fun matchesCaller(methodSignature: String): Boolean =
            when {
                caller.endsWith(PREFIX_WILDCARD_SUFFIX) ->
                    methodSignature.startsWith(caller.removeSuffix("**"))
                caller.endsWith(CLASS_WILDCARD_SUFFIX) ->
                    methodSignature.substringBefore('#') == caller.removeSuffix(CLASS_WILDCARD_SUFFIX)
                else -> methodSignature == caller
            }

        /** Stable SHA-256 over this entry's canonical YAML encoding, used in applied-waiver audits. */
        public fun auditDigest(): String = Sha256.hexUtf8(YamlSupport.dumpYaml(encodeEntry(this)))

        private fun validateCallerPattern() {
            if (!isWildcard) {
                return
            }
            requireConfig(escapeKind == EscapeKind.JNI_NATIVE_SUMMARY) {
                "Waiver '$id': wildcard caller '$caller' is only allowed for JNI_NATIVE_SUMMARY"
            }
            requireConfig(justification.isNotBlank()) {
                "Waiver '$id': wildcard caller '$caller' requires a non-blank justification"
            }
            if (caller.endsWith(PREFIX_WILDCARD_SUFFIX)) {
                val segments = caller.removeSuffix(PREFIX_WILDCARD_SUFFIX).split('/')
                requireConfig(segments.size >= MIN_PREFIX_SEGMENTS && segments.none { it.isBlank() || '*' in it || '#' in it }) {
                    "Waiver '$id': prefix caller '$caller' must name at least $MIN_PREFIX_SEGMENTS package segments"
                }
            } else {
                val owner = caller.removeSuffix(CLASS_WILDCARD_SUFFIX)
                requireConfig(owner.isNotBlank() && '*' !in owner && '#' !in owner && '/' in owner) {
                    "Waiver '$id': class-wide caller '$caller' must name a package-qualified class"
                }
            }
        }

        private fun validateScopeWaiverFields() {
            if (!isScopeEscapeKind(escapeKind)) {
                return
            }
            requireConfig(isExactMethodSignature(caller)) {
                "Waiver '$id': ${escapeKind.name} caller '$caller' must be an exact method signature (owner#name(desc)ret)"
            }
            requireConfig(allowedTargets.isEmpty()) {
                "Waiver '$id': ${escapeKind.name} must not declare allowedTargets"
            }
            requireConfig(phase0PreInitClass == null) {
                "Waiver '$id': ${escapeKind.name} must not declare phase0PreInitClass"
            }
            requireConfig(justification.isNotBlank()) {
                "Waiver '$id': ${escapeKind.name} requires a non-blank justification"
            }
        }
    }

    /** Encodes waiver configuration to deterministic YAML. */
    public fun toYaml(): String =
        YamlSupport.dumpYaml(
            linkedMapOf(
                "schemaVersion" to schemaVersion,
                "waivers" to waivers.map(::encodeEntry),
            ),
        )

    public companion object {
        private const val CLASS_WILDCARD_SUFFIX = "#*"
        private const val PREFIX_WILDCARD_SUFFIX = "/**"
        private const val MIN_PREFIX_SEGMENTS = 2

        private fun isScopeEscapeKind(kind: EscapeKind): Boolean = kind == EscapeKind.SCOPE_ASYNC_ESCAPE || kind == EscapeKind.SCOPE_LIVE_HANDLE_OR_POOL

        private fun isExactMethodSignature(raw: String): Boolean {
            if (raw.any { it.isWhitespace() || it == '*' }) {
                return false
            }
            val hashIdx = raw.indexOf('#')
            val openIdx = if (hashIdx >= 0) raw.indexOf('(', hashIdx + 1) else -1
            val closeIdx = if (openIdx >= 0) raw.indexOf(')', openIdx + 1) else -1
            val hasValidDelimiters = hashIdx > 0 && openIdx > hashIdx + 1 && closeIdx > openIdx
            return hasValidDelimiters &&
                raw.substring(closeIdx + 1).isNotBlank() &&
                raw.indexOf('#', hashIdx + 1) == -1 &&
                raw.indexOf('(', openIdx + 1) == -1 &&
                raw.indexOf(')', closeIdx + 1) == -1
        }

        private fun requireConfig(
            condition: Boolean,
            message: () -> String,
        ) {
            if (!condition) {
                throw invalidConfig(message())
            }
        }

        /** Parses `sbob-waivers.yaml` with fail-closed validation of fields and effects. */
        public fun fromYaml(yaml: String): SbobWaivers {
            val root = YamlSupport.loadRootMap(yaml, "sbob-waivers.yaml")
            val entries = root.optionalMapList("waivers").map(::decodeEntry)
            return SbobWaivers(
                schemaVersion = root.requireString("schemaVersion", "sbob-waivers.yaml"),
                waivers = entries,
            )
        }

        private fun encodeEntry(waiver: WaiverEntry): Map<String, Any?> {
            val entry = linkedMapOf<String, Any?>(
                "id" to waiver.id,
                "caller" to waiver.caller,
                "escapeKind" to waiver.escapeKind.name,
                "allowedTargets" to waiver.allowedTargets,
                "declaredEffects" to waiver.declaredEffects.map { it.name }.sorted(),
                "justification" to waiver.justification,
            )
            waiver.expiresOnUtc?.let { entry["expiresOnUtc"] = it }
            waiver.steadyStateEffects?.let { fx -> entry["steadyStateEffects"] = fx.map { it.name }.sorted() }
            waiver.phase0PreInitClass?.let { entry["phase0PreInitClass"] = it }
            return entry
        }

        private fun decodeEntry(entry: Map<String, Any?>): WaiverEntry {
            val id = entry.requireString("id", "waivers")
            val escapeKind = parseEscapeKind(entry.requireString("escapeKind", "waivers"))
            val effects = entry.optionalStringList("declaredEffects").map(::parseEffect).toSet()
            val steady =
                if (entry.containsKey("steadyStateEffects")) {
                    entry.optionalStringList("steadyStateEffects").map(::parseEffect).toSet()
                } else {
                    null
                }
            val expires = entry.optionalString("expiresOnUtc")
            if (expires != null) {
                val _ = parseDateOrFail(expires, id)
            }
            return WaiverEntry(
                id = id,
                caller = entry.requireString("caller", "waivers"),
                escapeKind = escapeKind,
                allowedTargets = entry.optionalStringList("allowedTargets"),
                declaredEffects = effects,
                justification = entry.requireString("justification", "waivers"),
                expiresOnUtc = expires,
                steadyStateEffects = steady,
                phase0PreInitClass = entry.optionalString("phase0PreInitClass"),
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
