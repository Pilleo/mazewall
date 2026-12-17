package io.mazewall.sbob.gradle.internal

import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobWaivers
import java.io.File
import java.nio.file.Files
import java.time.LocalDate

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object TaskOptionsMapper {
    fun buildOptions(
        layout: PackagingLayout,
        containerJarPath: String?,
        nativeBinaryPath: String?,
        profileName: String?,
        waiversFile: File?,
        assertVendor: Boolean,
        embedSpringAotProperty: Boolean,
        referenceDateRaw: String?,
    ): GeneratorOptions {
        val waivers =
            if (waiversFile != null && Files.isRegularFile(waiversFile.toPath())) {
                SbobWaivers.fromYaml(Files.readString(waiversFile.toPath()))
            } else {
                SbobWaivers()
            }
        val refDate = referenceDateRaw?.takeIf { it.isNotBlank() }?.let { LocalDate.parse(it) }
        return GeneratorOptions(
            packagingLayout = layout,
            containerJarPath = containerJarPath,
            nativeBinaryPath = nativeBinaryPath,
            profileName = profileName,
            assertVendor = assertVendor,
            waivers = waivers,
            referenceDateUtc = refDate,
            embedSpringAotProperty = embedSpringAotProperty,
        )
    }
}
