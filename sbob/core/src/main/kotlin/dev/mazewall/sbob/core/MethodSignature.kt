package dev.mazewall.sbob.core

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Canonical JVM internal method identifier formatted as `<internalClass>#<name><descriptor>`.
 */
public data class MethodSignature(
    public val owner: String,
    public val name: String,
    public val descriptor: String,
) : Comparable<MethodSignature> {
    override fun compareTo(other: MethodSignature): Int = toString().compareTo(other.toString())

    override fun toString(): String = "$owner#$name$descriptor"

    public companion object {
        /** Parses `<owner>#<name><descriptor>` into a [MethodSignature]. */
        public fun parse(raw: String): MethodSignature {
            val hashIdx = raw.indexOf('#')
            require(hashIdx > 0) { "Invalid method signature (missing '#'): $raw" }
            val parenIdx = raw.indexOf('(', hashIdx + 1)
            require(parenIdx > hashIdx + 1) { "Invalid method signature (missing '('): $raw" }
            val closeIdx = raw.indexOf(')', parenIdx + 1)
            require(closeIdx > parenIdx) { "Invalid method signature (missing ')'): $raw" }
            require(closeIdx < raw.length - 1) { "Invalid method signature (missing return type): $raw" }
            require(raw.indexOf('(', parenIdx + 1) == -1 && raw.indexOf(')', closeIdx + 1) == -1) {
                "Invalid method signature (malformed descriptor): $raw"
            }
            return MethodSignature(
                owner = raw.substring(0, hashIdx),
                name = raw.substring(hashIdx + 1, parenIdx),
                descriptor = raw.substring(parenIdx),
            )
        }

        internal fun parseOrNull(raw: String): MethodSignature? {
            val hashIdx = raw.indexOf('#')
            val parenIdx = if (hashIdx > 0) raw.indexOf('(', hashIdx + 1) else -1
            val closeIdx = if (parenIdx > hashIdx + 1) raw.indexOf(')', parenIdx + 1) else -1
            val valid =
                closeIdx > parenIdx &&
                    closeIdx < raw.length - 1 &&
                    raw.indexOf('(', parenIdx + 1) == -1 &&
                    raw.indexOf(')', closeIdx + 1) == -1
            return if (valid) {
                MethodSignature(
                    owner = raw.substring(0, hashIdx),
                    name = raw.substring(hashIdx + 1, parenIdx),
                    descriptor = raw.substring(parenIdx),
                )
            } else {
                null
            }
        }
    }
}
