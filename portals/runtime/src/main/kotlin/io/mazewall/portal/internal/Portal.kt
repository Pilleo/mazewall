package io.mazewall.portal.internal
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.ProcessBroker
import io.mazewall.portal.spi.PortalGeneratedNames
import io.mazewall.portal.wire.PortalGeneratedContract
import io.mazewall.portal.wire.PortalWireBroker

/**
 * Loads a KotlinPoet-generated host stub. Never instantiates a guest `Impl`
 * in the broker; missing stubs fail closed.
 */
internal object Portal {
    @OptIn(MazewallInternal::class)
    public fun <T : Any> create(
        type: Class<T>,
        schemaId: String,
        broker: () -> ProcessBroker,
    ): T {
        val stubName = PortalGeneratedNames.stubBinaryName(type)
        val stubClass =
            try {
                Class.forName(stubName, false, type.classLoader)
            } catch (e: ClassNotFoundException) {
                throw PortalCallException(
                    "Missing generated portal stub $stubName for ${type.name}. " +
                        "Generate it with :portals:codegen. Guest implementations are never loaded in the broker.",
                    evidence = PortalInvocationEvidence.NOT_STARTED,
                    cause = e,
                )
            }
        require(type.isAssignableFrom(stubClass)) {
            "$stubName does not implement ${type.name}"
        }
        require(!stubClass.name.endsWith("Impl")) {
            "refusing to load ${stubClass.name} as a portal stub"
        }
        val generated = stubClass.getAnnotation(PortalGeneratedContract::class.java)
        require(generated != null && generated.schemaId == schemaId) {
            "Generated stub $stubName is missing @PortalGeneratedContract or its schema does not match the registered Portal contract"
        }
        val ctor =
            try {
                stubClass.getConstructor(PortalWireBroker::class.java)
            } catch (e: NoSuchMethodException) {
                throw PortalCallException(
                    "Generated stub $stubName must have a constructor(PortalWireBroker)",
                    evidence = PortalInvocationEvidence.NOT_STARTED,
                    cause = e,
                )
            }

        return type.cast(ctor.newInstance(broker()))
    }
}
