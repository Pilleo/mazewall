package dev.mazewall.portal.spi

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest

/** Strict UTF-8 resource format used by generated host and worker metadata. */
@MazewallInternal
public object PortalServiceManifestCodec {
    private const val FORMAT_KEY: String = "format"
    private const val FORMAT_VALUE: String = "1"

    private val expectedKeys: Set<String> =
        setOf(
            FORMAT_KEY,
            "serviceId",
            "contractName",
            "implementationName",
            "dispatcherName",
            "schemaId",
            "isolationGroup",
            "instanceMode",
            "policyProfile",
            "workerArtifact",
        )

    public fun encode(manifest: PortalServiceManifest): String =
        buildString {
            appendLine("$FORMAT_KEY=$FORMAT_VALUE")
            appendLine("serviceId=${manifest.serviceId.value}")
            appendLine("contractName=${manifest.contractName}")
            appendLine("implementationName=${manifest.implementationName}")
            appendLine("dispatcherName=${manifest.dispatcherName}")
            appendLine("schemaId=${manifest.schemaId}")
            appendLine("isolationGroup=${manifest.isolationGroup}")
            appendLine("instanceMode=${manifest.instanceMode.name}")
            appendLine("policyProfile=${manifest.policyProfile}")
            appendLine("workerArtifact=${manifest.workerArtifact}")
        }.also { PortalCatalogResource.requireTextSize(it, "portal service manifest ${manifest.serviceId.value}") }

    public fun decode(resource: String): PortalServiceManifest {
        PortalCatalogResource.requireTextSize(resource, "portal service manifest")
        require('\r' !in resource) { "portal service manifest must use LF line endings" }
        val values = linkedMapOf<String, String>()
        resource.removeSuffix("\n").lineSequence().forEach { line ->
            require(line.isNotEmpty()) { "portal service manifest contains an empty line" }
            val delimiter = line.indexOf('=')
            require(delimiter > 0) { "portal service manifest entry must be key=value: $line" }
            val key = line.substring(0, delimiter)
            val value = line.substring(delimiter + 1)
            require(key in expectedKeys) { "portal service manifest has unknown key: $key" }
            require(values.put(key, value) == null) { "portal service manifest has duplicate key: $key" }
        }
        require(values.keys == expectedKeys) {
            "portal service manifest keys must be exactly ${expectedKeys.sorted().joinToString()}"
        }
        require(values.getValue(FORMAT_KEY) == FORMAT_VALUE) {
            "unsupported portal service manifest format: ${values.getValue(FORMAT_KEY)}"
        }
        return PortalServiceManifest(
            serviceId = PortalServiceId(values.getValue("serviceId")),
            contractName = values.getValue("contractName"),
            implementationName = values.getValue("implementationName"),
            dispatcherName = values.getValue("dispatcherName"),
            schemaId = values.getValue("schemaId"),
            isolationGroup = values.getValue("isolationGroup"),
            instanceMode = PortalInstanceMode.valueOf(values.getValue("instanceMode")),
            policyProfile = values.getValue("policyProfile"),
            workerArtifact = values.getValue("workerArtifact"),
        )
    }
}

/** Loads generated service manifests through an explicit, bounded catalog resource. */
@MazewallInternal
public object PortalServiceManifestCatalog {
    private const val RESOURCE_ROOT: String = "META-INF/mazewall/portal"
    private const val INDEX_RESOURCE: String = "$RESOURCE_ROOT/services.index"
    private const val SERVICE_RESOURCE_ROOT: String = "$RESOURCE_ROOT/services"

    @MazewallInternal
    public fun encodeIndex(serviceIds: Collection<String>): String = PortalCatalogResource.encodeIndex(serviceIds, "portal service manifest index") { val _ = PortalServiceId(it) }

    public fun load(loader: ClassLoader): List<PortalServiceManifest> {
        val serviceIds = linkedSetOf<PortalServiceId>()
        loader
            .getResources(INDEX_RESOURCE)
            .toList()
            .sortedBy { it.toExternalForm() }
            .forEach { resource ->
                PortalCatalogResource
                    .read(resource, "portal service manifest index")
                    .removeSuffix("\n")
                    .lineSequence()
                    .forEach { line ->
                        require(line.isNotBlank()) { "portal service manifest index contains a blank service ID" }
                        val serviceId = PortalServiceId(line)
                        require(serviceIds.add(serviceId)) { "portal service manifest index has duplicate service ID: ${serviceId.value}" }
                    }
            }
        return serviceIds
            .sortedBy { it.value }
            .map { serviceId ->
                val resourceName = "$SERVICE_RESOURCE_ROOT/${serviceId.value}"
                val resources = loader.getResources(resourceName).toList()
                require(resources.size == 1) {
                    "portal service manifest $resourceName must resolve exactly once, found ${resources.size}"
                }
                val manifest = PortalServiceManifestCodec.decode(PortalCatalogResource.read(resources.single(), "portal service manifest"))
                require(manifest.serviceId == serviceId) {
                    "portal service manifest $resourceName declares ${manifest.serviceId.value}"
                }
                manifest
            }
    }
}
