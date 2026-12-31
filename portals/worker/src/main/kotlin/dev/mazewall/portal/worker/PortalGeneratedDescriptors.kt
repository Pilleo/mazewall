package dev.mazewall.portal.worker

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.spi.PortalServiceManifestCatalog
import dev.mazewall.portal.wire.PortalGeneratedContract

/** Validates the configured packaged worker without initializing guest classes. */
@MazewallInternal
public fun verifyGeneratedWorkerConfiguration(
    loader: ClassLoader,
    serviceIds: Set<String>,
) {
    val manifests = verifiedGeneratedManifests(loader)
    val missing = serviceIds - manifests.map { it.serviceId.value }.toSet()
    require(missing.isEmpty()) { "portal worker bundle has no generated manifests for ${missing.sorted().joinToString()}" }
    val construction = PortalWorkerConstructionContext(loader)
    manifests.filter { it.serviceId.value in serviceIds }.forEach { manifest ->
        try {
            val contract = Class.forName(manifest.contractName, false, loader)
            val implementation = Class.forName(manifest.implementationName, false, loader)
            require(contract.isAssignableFrom(implementation)) {
                "${implementation.name} does not implement ${contract.name}"
            }
            construction.validate(implementation)
        } catch (failure: ReflectiveOperationException) {
            failConfiguration(manifest, failure)
        } catch (failure: LinkageError) {
            failConfiguration(manifest, failure)
        } catch (failure: IllegalArgumentException) {
            failConfiguration(manifest, failure)
        }
    }
}

private fun failConfiguration(
    manifest: PortalServiceManifest,
    failure: Throwable,
): Nothing = throw IllegalArgumentException("portal service ${manifest.serviceId.value} worker configuration: ${failure.message ?: failure.javaClass.simpleName}", failure)

internal fun generatedManifestEntries(
    loader: ClassLoader,
    group: String? = null,
): List<String> =
    verifiedGeneratedManifests(loader, group).map { manifest ->
    "${manifest.contractName}=${manifest.implementationName};${manifest.dispatcherName}"
}

/** Resolves generated manifests and dispatchers before a worker initializes a guest implementation. */
@OptIn(MazewallInternal::class)
private fun verifiedGeneratedManifests(
    loader: ClassLoader,
    group: String? = null,
): List<PortalServiceManifest> {
    val manifests = PortalServiceManifestCatalog.load(loader).filter { group == null || it.isolationGroup == group }
    require(group == null || manifests.isNotEmpty()) { "required worker group has no generated manifests" }
    manifests
        .groupBy { it.isolationGroup }
        .forEach { (manifestGroup, members) ->
            val launchShapes = members.map { Triple(it.workerArtifact, it.policyProfile, it.instanceMode) }.toSet()
            require(launchShapes.size == 1) {
                "portal worker isolation group $manifestGroup has incompatible worker artifact, policy profile, or instance mode"
            }
        }
    manifests.forEach { manifest ->
        val resourceName = "META-INF/mazewall/portal/${manifest.contractName}"
        val resources = loader.getResources(resourceName).toList()
        require(resources.size == 1) {
            "portal worker requires exactly one generated dispatcher descriptor for ${manifest.contractName}; " +
                "package the portalWorkerJar on the worker classpath"
        }
        val dispatcher = resources.single().openStream().use { stream ->
            val bytes = stream.readNBytes(4097)
            require(bytes.size <= 4096) { "oversized portal dispatcher descriptor for ${manifest.contractName}" }
            bytes.toString(Charsets.UTF_8).trim()
        }
        require(dispatcher == manifest.dispatcherName) {
            "portal service ${manifest.serviceId.value} dispatcher descriptor conflicts with its manifest"
        }
        val dispatcherClass =
            try {
                Class.forName(dispatcher, false, loader)
            } catch (failure: ReflectiveOperationException) {
                failConfiguration(manifest, failure)
            } catch (failure: LinkageError) {
                failConfiguration(manifest, failure)
            }
        val generatedSchemaId = readGeneratedContractSchemaId(dispatcherClass)
        require(generatedSchemaId != null && generatedSchemaId == manifest.schemaId) {
            "portal service ${manifest.serviceId.value} dispatcher is missing @PortalGeneratedContract or its schema does not match its manifest"
        }
        verifyDispatcherHandleShape(manifest, dispatcherClass)
    }
    return manifests
}

private fun verifyDispatcherHandleShape(
    manifest: PortalServiceManifest,
    dispatcherClass: Class<*>,
) {
    val hasCallbackIds =
        dispatcherClass.methods.any {
            it.name == "getCALLBACK_METHOD_IDS" && it.parameterCount == 0 && it.returnType == IntArray::class.java
        }
    val hasHandle5 = findGeneratedHandle5(dispatcherClass) != null
    val hasHandle4 = findGeneratedHandle4(dispatcherClass) != null
    require(!hasCallbackIds || hasHandle5) {
        "portal service ${manifest.serviceId.value} dispatcher declares CALLBACK_METHOD_IDS without 5-arg handle(..., PortalWorkerCallbackSink)"
    }
    require(hasHandle5 || hasHandle4) {
        "portal service ${manifest.serviceId.value} dispatcher is missing generated handle(...) method"
    }
}

private fun readGeneratedContractSchemaId(dispatcherClass: Class<*>): String? {
    dispatcherClass.getAnnotation(PortalGeneratedContract::class.java)?.let { return it.schemaId }
    val annotation =
        dispatcherClass.annotations.firstOrNull {
            it.annotationClass.java.name == PortalGeneratedContract::class.java.name
        } ?: return null
    val method = annotation.annotationClass.java.getMethod("schemaId")
    return method.invoke(annotation) as? String
}

/** Strictly publish every generated manifest entry before the worker accepts a request. */
internal fun PortalDispatcherTable.Builder.bootstrapGeneratedManifests(
    loader: ClassLoader,
    group: String? = null,
): Int {
    val manifests = verifiedGeneratedManifests(loader, group)
    if (manifests.isEmpty()) return 0
    val factories =
        manifests
            .map { manifest ->
                manifest.implementationName to
                    PortalReflectiveWorkerFactory()
            }.toMap()
    val services = PortalWorkerServiceRegistry(manifests, factories, loader)
    manifests.forEach { manifest ->
        val implementation = services.group(manifest.isolationGroup).getValue(manifest.serviceId.value)
        registerGeneratedManifest(manifest, implementation, loader)
    }
    return manifests.size
}

/** Generated manifests are authoritative; the property remains a migration-only fallback. */
internal fun bootstrapWorkerDispatchers(
    builder: PortalDispatcherTable.Builder,
    legacyEntries: String?,
    loader: ClassLoader,
    group: String? = null,
): Int {
    val manifestEntries = builder.bootstrapGeneratedManifests(loader, group)
    return if (manifestEntries > 0) manifestEntries else builder.bootstrapGenerated(legacyEntries, loader)
}

/** Resolves generated metadata only through the worker's defining loader, before guest construction. */
internal fun PortalDispatcherTable.Builder.bootstrapGenerated(
    raw: String?,
    loader: ClassLoader,
): Int {
    requireActive()
    if (raw.isNullOrBlank()) return 0
    val entries = raw.split(',').map { entry ->
        val pair = entry.trim().split('=')
        require(pair.size == 2) { "expected Service=Implementation for generated worker entry" }
        val service = pair[0].trim()
        require(service.matches(Regex("[A-Za-z_$][A-Za-z0-9_$.]*"))) { "invalid portal service name: $service" }
        val implementation = pair[1].substringBefore(';').trim()
        val resources = loader.getResources("META-INF/mazewall/portal/$service").toList()
        require(resources.size == 1) {
            "portal worker requires exactly one generated dispatcher descriptor for $service; package the portalWorkerJar on the worker classpath"
        }
        val dispatcher = resources.single().openStream().use { stream ->
            val bytes = stream.readNBytes(4097)
            require(bytes.size <= 4096) { "oversized portal dispatcher descriptor for $service" }
            bytes.toString(Charsets.UTF_8).trim()
        }
        require(dispatcher.matches(Regex("[A-Za-z_$][A-Za-z0-9_$.]*"))) { "invalid portal dispatcher descriptor for $service" }
        if (';' in pair[1]) {
            require(pair[1].substringAfter(';').trim() == dispatcher) { "explicit dispatcher conflicts with generated descriptor for $service" }
        }
        "$service=$implementation;$dispatcher"
    }
    entries.forEach { registerGeneratedEntry(it, loader) }
    return entries.size
}
