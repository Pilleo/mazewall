package io.mazewall.portal.codegen

import com.squareup.kotlinpoet.ClassName
import com.squareup.kotlinpoet.FileSpec
import com.squareup.kotlinpoet.FunSpec
import com.squareup.kotlinpoet.KModifier
import com.squareup.kotlinpoet.ParameterizedTypeName.Companion.parameterizedBy
import com.squareup.kotlinpoet.PropertySpec
import com.squareup.kotlinpoet.TypeSpec
import com.squareup.kotlinpoet.asClassName
import io.mazewall.portal.PortalGroup
import io.mazewall.portal.PortalServiceManifest
import io.mazewall.portal.PortalServiceRef
import io.mazewall.portal.spi.PortalServiceManifestCatalog
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.model.ObjectFactory
import org.gradle.api.provider.Property
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Path
import javax.inject.Inject
import javax.lang.model.SourceVersion

public open class PortalGroupCatalogExtension
    @Inject
    constructor(
    objects: ObjectFactory,
) {
    /** Package of the generated application-owned PortalGroups object. */
    public val packageName: Property<String> = objects.property(String::class.java)

    /** Explicit producer artifacts and any dependencies needed to resolve their contracts. */
    public val manifests: ConfigurableFileCollection = objects.fileCollection()
}

internal class PortalGroupCatalog(
    private val packageName: String,
) {
    init {
        require(SourceVersion.isName(packageName)) { "invalid Portal group catalog package: $packageName" }
    }

    fun write(
        output: Path,
        localManifests: Path,
        dependencies: Set<File>,
        contractLoader: ClassLoader,
    ) {
        val artifacts = dependencies.map { it.toURI().toURL() }
        val roots = (listOf(localManifests.toUri().toURL()) + artifacts).toTypedArray()
        val manifests = URLClassLoader(roots, null).use(PortalServiceManifestCatalog::load)
        val spec = URLClassLoader(artifacts.toTypedArray(), contractLoader).use { loader -> generate(manifests, loader) }
        spec.writeTo(output)
    }

    @OptIn(com.squareup.kotlinpoet.DelicateKotlinPoetApi::class)
    private fun generate(
        manifests: List<PortalServiceManifest>,
        loader: ClassLoader,
    ): FileSpec {
        val groupNames = identifiers(manifests.map { it.isolationGroup }.distinct(), "isolation group")
        val serviceNames = identifiers(manifests.map { it.serviceId.value }, "service")
        val catalog = TypeSpec.objectBuilder(CATALOG)
        for ((id, name) in groupNames) {
            val marker = marker(name)
            catalog.addType(
                TypeSpec
                    .classBuilder(marker.simpleName)
                    .primaryConstructor(FunSpec.constructorBuilder().addModifiers(KModifier.PRIVATE).build())
                    .build(),
            )
            catalog.addProperty(
                PropertySpec
                    .builder("GROUP_$name", GROUP.parameterizedBy(marker))
                    .addAnnotation(JvmField::class)
                    .initializer("%T(%S)", GROUP, id)
                    .build(),
            )
        }
        manifests.forEach { manifest ->
            val contract = Class.forName(manifest.contractName, false, loader).asClassName()
            val name = serviceNames.getValue(manifest.serviceId.value)
            val group = marker(groupNames.getValue(manifest.isolationGroup))
            catalog.addProperty(
                PropertySpec
                    .builder("SERVICE_$name", SERVICE.parameterizedBy(group, contract))
                    .addAnnotation(JvmField::class)
                    .initializer("%T(%S, %S, %T::class.java)", SERVICE, manifest.isolationGroup, manifest.serviceId.value, contract)
                    .build(),
            )
        }
        return FileSpec.builder(packageName, CATALOG).addType(catalog.build()).build()
    }

    private fun marker(name: String): ClassName = ClassName(packageName, CATALOG, "Group_$name")

    private fun identifiers(
        values: List<String>,
        kind: String,
    ): Map<String, String> {
        val names = values.sorted().associateWith { value -> value.uppercase(java.util.Locale.ROOT).replace(INVALID_IDENTIFIER_CHARACTER, "_") }
        val collisions = names.entries
            .groupBy { it.value }
            .values
            .filter { it.size > 1 }
        require(collisions.isEmpty()) {
            "Portal group catalog $kind names collide: ${collisions.joinToString { entries -> entries.joinToString("/") { it.key } }}"
        }
        return names
    }

    private companion object {
        const val CATALOG = "PortalGroups"
        val GROUP = PortalGroup::class.asClassName()
        val SERVICE = PortalServiceRef::class.asClassName()
        val INVALID_IDENTIFIER_CHARACTER = Regex("[^A-Z0-9_]")
    }
}
