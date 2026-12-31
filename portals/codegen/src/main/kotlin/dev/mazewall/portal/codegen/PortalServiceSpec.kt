package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import org.gradle.api.Named
import org.gradle.api.provider.Property
import javax.inject.Inject

/** A named service in a single-project Portal build. */
public abstract class PortalServiceSpec
    @Inject
    constructor(
    private val serviceName: String,
) : Named {
    final override fun getName(): String = serviceName

    public abstract val contractName: Property<String>
    public abstract val implementationName: Property<String>
    public abstract val instanceMode: Property<PortalInstanceMode>
    public abstract val policyProfile: Property<String>

    /** Omit to give the service its own group. Set explicitly to share a group. */
    public abstract val isolationGroup: Property<String>

    /** Omit to use the project's conventional worker artifact key. */
    public abstract val workerArtifact: Property<String>

    internal fun registration(defaultWorkerArtifact: String): PortalServiceRegistration =
        PortalServiceRegistration(
            name,
            required(contractName, "contractName"),
            required(implementationName, "implementationName"),
            isolationGroup.orElse(name).get(),
            required(instanceMode, "instanceMode"),
            required(policyProfile, "policyProfile"),
            workerArtifact.orElse(defaultWorkerArtifact).get(),
        )

    private fun <T : Any> required(
        property: Property<T>,
        field: String,
    ): T =
        requireNotNull(property.orNull) {
            "portalCodegen.services '$name' (group '${isolationGroup.orElse(name).get()}') requires $field"
        }
}
