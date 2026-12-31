package dev.mazewall.enforcer.internal

import dev.mazewall.enforcer.api.Platform

/** Resolves `dev.mazewall.fallback` / `IO_MAZEWALL_FALLBACK` configuration into a typed outcome. */
internal object FallbackConfigParser {
    const val PROPERTY: String = "dev.mazewall.fallback"
    const val ENV_VAR: String = "IO_MAZEWALL_FALLBACK"

    internal data class Resolution(
        val behavior: Platform.FallbackBehavior,
        val invalidRawValue: String? = null,
    )

    internal fun resolve(
        propertyValue: String?,
        envValue: String?,
    ): Resolution {
        val raw = propertyValue ?: envValue ?: return Resolution(Platform.FallbackBehavior.FAIL)
        val matched = Platform.FallbackBehavior.entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }
        return if (matched != null) {
            Resolution(matched)
        } else {
            Resolution(Platform.FallbackBehavior.FAIL, invalidRawValue = raw)
        }
    }
}
