package io.mazewall.portal

import io.mazewall.portal.spi.schema.BoundaryTypes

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

@OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)
internal object PortalTypeAdapterRegistry {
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
