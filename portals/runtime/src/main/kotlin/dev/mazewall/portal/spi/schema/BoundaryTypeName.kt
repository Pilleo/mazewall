package dev.mazewall.portal.spi.schema

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Pure-JDK nominal type descriptor shared across `:portals:runtime`, `:portals:worker`,
 * and `:portals:codegen` without pulling KotlinPoet into runtime modules.
 */
@MazewallInternal
public data class BoundaryTypeName(
    public val packageName: String,
    public val simpleNames: List<String>,
) {
    init {
        require(simpleNames.isNotEmpty() && simpleNames.all(String::isNotBlank)) {
            "BoundaryTypeName requires at least one non-blank simple name"
        }
    }

    public val canonicalName: String
        get() =
            if (packageName.isEmpty()) {
                simpleNames.joinToString(".")
            } else {
                "$packageName.${simpleNames.joinToString(".")}"
            }

    public val binaryName: String
        get() =
            if (packageName.isEmpty()) {
                simpleNames.joinToString("$")
            } else {
                "$packageName.${simpleNames.joinToString("$")}"
            }

    public val internalName: String
        get() = binaryName.replace('.', '/')

    public val descriptor: String
        get() = "L$internalName;"

    @MazewallInternal
    public companion object {
        @JvmStatic
        public fun fromClass(type: Class<*>): BoundaryTypeName {
            require(!type.isPrimitive && !type.isArray && !type.isLocalClass && !type.isAnonymousClass) {
                "BoundaryTypeName requires a named reference class, got ${type.name}"
            }
            val names = ArrayDeque<String>()
            var current: Class<*>? = type
            while (current != null) {
                names.addFirst(current.simpleName)
                current = current.enclosingClass
            }
            return BoundaryTypeName(
                packageName = type.packageName,
                simpleNames = java.util.List.copyOf(names),
            )
        }
    }
}
