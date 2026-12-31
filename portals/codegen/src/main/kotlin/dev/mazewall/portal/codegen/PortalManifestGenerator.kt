package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.spi.PortalGeneratedNames

/** Explicit build-time binding between a public contract and a worker implementation. */
public data class PortalServiceRegistration(
    val serviceId: String,
    val contractName: String,
    val implementationName: String,
    val isolationGroup: String,
    val instanceMode: PortalInstanceMode,
    val policyProfile: String,
    val workerArtifact: String,
) : java.io.Serializable

/** Produces metadata without loading or constructing a guest implementation. */
internal object PortalManifestGenerator {
    fun generate(
        contract: Class<*>,
        registration: PortalServiceRegistration,
    ): PortalServiceManifest = generate(ResolvedPortalContract.compile(contract), registration)

    fun generate(
        schema: PortalServiceSchema,
        registration: PortalServiceRegistration,
    ): PortalServiceManifest {
        val contract = schema.service
        require(registration.contractName == contract.name) {
            "portal registration ${registration.serviceId} contractName does not match loaded contract ${contract.name}"
        }
        return PortalServiceManifest(
            serviceId = PortalServiceId(registration.serviceId),
            contractName = contract.name,
            implementationName = registration.implementationName,
            dispatcherName = PortalGeneratedNames.dispatcherBinaryName(contract),
            schemaId = PortalWireSchema.fingerprint(schema),
            isolationGroup = registration.isolationGroup,
            instanceMode = registration.instanceMode,
            policyProfile = registration.policyProfile,
            workerArtifact = registration.workerArtifact,
        )
    }

    fun schemaFingerprint(contract: Class<*>): String = PortalWireSchema.fingerprint(ResolvedPortalContract.compile(contract))
}
