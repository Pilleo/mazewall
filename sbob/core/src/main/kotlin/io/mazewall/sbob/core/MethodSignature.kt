package io.mazewall.sbob.core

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
            return MethodSignature(
                owner = raw.substring(0, hashIdx),
                name = raw.substring(hashIdx + 1, parenIdx),
                descriptor = raw.substring(parenIdx),
            )
        }

        internal fun parseOrNull(raw: String): MethodSignature? {
            val hashIdx = raw.indexOf('#')
            if (hashIdx <= 0) return null
            val parenIdx = raw.indexOf('(', hashIdx + 1)
            if (parenIdx <= hashIdx + 1) return null
            return MethodSignature(
                owner = raw.substring(0, hashIdx),
                name = raw.substring(hashIdx + 1, parenIdx),
                descriptor = raw.substring(parenIdx),
            )
        }
    }
}
