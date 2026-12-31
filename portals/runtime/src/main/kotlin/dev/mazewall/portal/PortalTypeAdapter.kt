package dev.mazewall.portal

import dev.mazewall.portal.spi.RuntimePortalProtocol
import dev.mazewall.portal.spi.schema.BoundaryTypes

/**
 * Bidirectional surrogate adapter mapping a non-boundary [External] type to a validated [Wire]
 * boundary type without reflection or arbitrary serialization.
 *
 * Implementations must be stateless and thread-safe. Each registered adapter's [id] is included
 * in the structural schema fingerprint so host and worker reject mismatches fail-closed.
 */
public interface PortalTypeAdapter<External : Any, Wire : Any> {
    /** Stable non-blank identifier included in the structural schema fingerprint. */
    public val id: String

    /** The external type accepted and returned at the service contract boundary. */
    public val externalType: Class<External>

    /** The surrogate wire type, which must itself satisfy `BoundaryTypes`. */
    public val wireType: Class<Wire>

    /** Converts an [External] value into its validated [Wire] surrogate. */
    public fun toWire(value: External): Wire

    /** Reconstructs an [External] value from a decoded [Wire] surrogate. */
    public fun fromWire(wire: Wire): External
}

internal data class ValidatedTypeAdapter(
    val index: Int,
    val adapter: PortalTypeAdapter<*, *>,
    val wireKind: BoundaryTypes.Kind.Value,
)

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
internal object PortalTypeAdapterRegistry {
    private const val MOD_PUBLIC = 0x0001
    private const val MOD_STATIC = 0x0008
    private const val MOD_ABSTRACT = 0x0400

    fun validateLaunchableAdapterClasses(adapters: List<PortalTypeAdapter<*, *>>): List<String> {
        if (adapters.isEmpty()) return emptyList()
        val sorted = validateAndSort(adapters)
        val seenClassNames = LinkedHashSet<String>(sorted.size)
        return sorted.map { entry ->
            val adapter = entry.adapter
            val cls = adapter.javaClass
            val name = cls.name
            require(!cls.isAnonymousClass && !cls.isLocalClass) {
                "PortalTypeAdapter '${adapter.id}' ($name) must be a public concrete top-level or static class " +
                    "with a public no-arg constructor (anonymous/local adapters cannot be instantiated in worker processes)"
            }
            val modifiers = cls.modifiers
            require(
                !cls.isInterface &&
                    !cls.isArray &&
                    !cls.isPrimitive &&
                    !cls.isEnum &&
                    !cls.isAnnotation &&
                    (modifiers and MOD_PUBLIC) != 0 &&
                    (modifiers and MOD_ABSTRACT) == 0 &&
                    hasPublicStaticEnclosingChain(cls),
            ) {
                "PortalTypeAdapter '${adapter.id}' ($name) must be a public concrete top-level or static class with a public no-arg constructor"
            }
            val ctor =
                try {
                    cls.getConstructor()
                } catch (missing: NoSuchMethodException) {
                    throw IllegalArgumentException(
                        "PortalTypeAdapter '${adapter.id}' ($name) must declare a public no-arg constructor for worker instantiation",
                        missing,
                    )
                }
            require((ctor.modifiers and MOD_PUBLIC) != 0) {
                "PortalTypeAdapter '${adapter.id}' ($name) no-arg constructor must be public"
            }
            RuntimePortalProtocol.validateTypeAdapterClassName(name)
            require(seenClassNames.add(name)) {
                "duplicate PortalTypeAdapter class for Portals.isolate: $name"
            }
            name
        }
    }

    private fun hasPublicStaticEnclosingChain(cls: Class<*>): Boolean {
        var current: Class<*>? = cls
        while (current != null) {
            val mods = current.modifiers
            if ((mods and MOD_PUBLIC) == 0) return false
            if (current.enclosingClass != null && (mods and MOD_STATIC) == 0) return false
            current = current.enclosingClass
        }
        return true
    }

    fun validateAndSort(adapters: List<PortalTypeAdapter<*, *>>): List<ValidatedTypeAdapter> {
        if (adapters.isEmpty()) return emptyList()
        val seenIds = LinkedHashSet<String>()
        val seenTypes = LinkedHashSet<Class<*>>()
        val sorted = adapters.sortedBy { it.id }
        return sorted.mapIndexed { index, adapter ->
            require(adapter.id.isNotBlank()) { "PortalTypeAdapter id must not be blank" }
            require(seenIds.add(adapter.id)) { "duplicate PortalTypeAdapter id: ${adapter.id}" }
            val ext = adapter.externalType
            val wire = adapter.wireType
            require(seenTypes.add(ext)) { "duplicate PortalTypeAdapter for externalType ${ext.name}" }
            require(ext != wire) { "PortalTypeAdapter '${adapter.id}' externalType and wireType must differ: ${ext.name}" }
            require(!ext.isPrimitive && ext != Void.TYPE && ext != Void::class.java && ext != Unit::class.java) {
                "PortalTypeAdapter '${adapter.id}' cannot adapt primitive or unit type ${ext.name}"
            }
            require(!BoundaryTypes.isBuiltInScalar(ext)) {
                "PortalTypeAdapter '${adapter.id}' cannot override built-in scalar type ${ext.name}"
            }
            require(!BoundaryTypes.isBuiltInContainer(ext)) {
                "PortalTypeAdapter '${adapter.id}' cannot override built-in container type ${ext.name}"
            }
            require(ext.name != BoundaryTypes.READ_FD) {
                "PortalTypeAdapter '${adapter.id}' cannot adapt capability type ${ext.name}"
            }
            // Validate wireType without adapters to forbid chained/cyclic surrogate definitions.
            val wireKind = BoundaryTypes.kindOfValue(wire, BoundaryTypes.PathContext.unspecified("adapter:${adapter.id}"))
            ValidatedTypeAdapter(index = index, adapter = adapter, wireKind = wireKind)
        }
    }
}
