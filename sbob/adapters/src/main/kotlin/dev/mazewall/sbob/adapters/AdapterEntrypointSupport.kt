package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object AdapterEntrypointSupport {
    const val MAX_CONFIG_BYTES = 4 * 1024 * 1024

    data class ResolvedAdapterEntrypoint(
        val entryInternal: String,
        val launcherMain: String,
    )

    fun resolve(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        frameworkLabel: String,
    ): ResolvedAdapterEntrypoint {
        val rawEntry =
            options.entryClass?.trim()?.takeIf(String::isNotEmpty)
                ?: universe.mainAttributes["Main-Class"]?.trim()?.takeIf(String::isNotEmpty)
                ?: throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "$frameworkLabel archive is missing Main-Class in META-INF/MANIFEST.MF (and no --entry-class provided)",
                )
        val entryInternal = rawEntry.replace('.', '/').trim('/')
        if (entryInternal.isEmpty() || universe.findClassBytes(entryInternal) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "$frameworkLabel entrypoint class bytecode not found in archive: $entryInternal",
            )
        }
        val launcherMain =
            universe.mainAttributes["Main-Class"]?.trim()?.takeIf(String::isNotEmpty)
                ?: entryInternal.replace('/', '.')
        return ResolvedAdapterEntrypoint(
            entryInternal = entryInternal,
            launcherMain = launcherMain,
        )
    }

    fun isValidJavaClassName(candidate: String): Boolean {
        if (candidate.isEmpty() || candidate.contains('/')) {
            return false
        }
        return candidate.split('.').all { segment ->
            segment.isNotEmpty() &&
                segment != "$" &&
                segment[0].isJavaIdentifierStart() &&
                !Character.isIdentifierIgnorable(segment[0]) &&
                segment.drop(1).all { ch -> ch.isJavaIdentifierPart() && !Character.isIdentifierIgnorable(ch) }
        }
    }

    fun requireBoundedConfig(
        bytes: ByteArray,
        path: String,
        label: String,
    ) {
        if (bytes.size > MAX_CONFIG_BYTES) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "$label '$path' exceeds maximum allowed size ($MAX_CONFIG_BYTES bytes)",
            )
        }
    }

    fun decodeStrictUtf8(
        bytes: ByteArray,
        path: String,
        label: String,
    ): String {
        requireBoundedConfig(bytes, path, label)
        val decoder =
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (ex: CharacterCodingException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "$label '$path' is not valid UTF-8",
                cause = ex,
            )
        }
    }
}
