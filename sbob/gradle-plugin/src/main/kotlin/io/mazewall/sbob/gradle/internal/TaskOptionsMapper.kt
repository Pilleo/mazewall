package io.mazewall.sbob.gradle.internal

import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobWaivers
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object TaskOptionsMapper {
    data class OptionsRequest(
        val layout: PackagingLayout,
        val containerJarPath: String? = null,
        val nativeBinaryPath: String? = null,
        val profileName: String? = null,
        val waiversFile: File? = null,
        val assertVendor: Boolean = false,
        val embedSpringAotProperty: Boolean = true,
        val strictLibraryClassLoading: Boolean = false,
        val referenceDateRaw: String? = null,
        val metadataRepos: List<Path> = emptyList(),
    )

    fun buildOptions(request: OptionsRequest): GeneratorOptions {
        val file = request.waiversFile
        val waivers =
            if (file != null && Files.isRegularFile(file.toPath())) {
                SbobWaivers.fromYaml(Files.readString(file.toPath()))
            } else {
                SbobWaivers()
            }
        val refDate = request.referenceDateRaw?.takeIf { it.isNotBlank() }?.let { LocalDate.parse(it) }
        return GeneratorOptions(
            packagingLayout = request.layout,
            containerJarPath = request.containerJarPath,
            nativeBinaryPath = request.nativeBinaryPath,
            profileName = request.profileName,
            assertVendor = request.assertVendor,
            waivers = waivers,
            referenceDateUtc = refDate,
            embedSpringAotProperty = request.embedSpringAotProperty,
            strictLibraryClassLoading = request.strictLibraryClassLoading,
            metadataRepos = request.metadataRepos,
        )
    }
}
