package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.SbobFrameworkAdapter
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Stage 0 fail-closed universal JVM contract verifier ("No Contract, No SBoB").
 * Delegates framework-specific checks and root discovery to a matching [SbobFrameworkAdapter]
 * when present, or validates plain JVM `Main-Class` / `entryClass` archives directly.
 */
internal object ContractValidator {
    private const val MIN_APP_CLASSFILE_MAJOR = 65
    private const val MIN_FRAMEWORK_GENERATED_MAJOR = 52
    private const val MIN_LIB_CLASSFILE_MAJOR = 45
    private const val MIN_CLASSFILE_HEADER_BYTES = 8
    private const val MAJOR_MAGIC_B3_INDEX = 3
    private const val MAJOR_HI_INDEX = 6
    private const val MAJOR_LO_INDEX = 7
    private const val BYTE_SHIFT = 8
    private const val BYTE_MASK = 0xFF
    private const val CLASS_MAGIC_0 = 0xCA.toByte()
    private const val CLASS_MAGIC_1 = 0xFE.toByte()
    private const val CLASS_MAGIC_2 = 0xBA.toByte()
    private const val CLASS_MAGIC_3 = 0xBE.toByte()

    private const val CLASSFILE_MAJOR_OFFSET = 44

    fun validateAndExtract(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        jdkIndex: JdkRuntimeIndex,
        adapter: SbobFrameworkAdapter?,
        advisoryResilienceMode: Boolean = false,
        advisoryBlindSpots: MutableList<String>? = null,
    ): FrameworkContribution {
        universe.validateHygiene()
        val contribution =
            adapter?.extract(universe, options)
                ?: extractUniversalContribution(universe, options, advisoryResilienceMode, advisoryBlindSpots)
        val effectiveMaxMajor = minOf(options.maxClassfileMajor, CLASSFILE_MAJOR_OFFSET + jdkIndex.featureVersion)
        verifySplitClassfileVersions(universe, effectiveMaxMajor, adapter, advisoryResilienceMode, advisoryBlindSpots)
        if (!jdkIndex.classExists("java/lang/Object")) {
            throw SbobFailureException(ExitCode.ERR_INVALID_JDK_IMAGE, "Target JDK missing java/lang/Object")
        }
        return contribution
    }

    private fun extractUniversalContribution(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        advisoryResilienceMode: Boolean,
        advisoryBlindSpots: MutableList<String>?,
    ): FrameworkContribution {
        val explicitEntry =
            options.entryClass?.trim()?.takeIf(String::isNotEmpty)
                ?: universe.mainAttributes["Start-Class"]?.trim()?.takeIf(String::isNotEmpty)
                ?: universe.mainAttributes["Main-Class"]?.trim()?.takeIf(String::isNotEmpty)
        if (explicitEntry == null && advisoryResilienceMode) {
            return extractAdvisoryLibraryContribution(universe, advisoryBlindSpots)
        }
        val rawEntry =
            explicitEntry
                ?: throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "Missing Main-Class in META-INF/MANIFEST.MF (and no --entry-class provided)",
                )
        val entryInternal = rawEntry.replace('.', '/')
        if (universe.findClassBytes(entryInternal) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Entrypoint class bytecode not found in archive: $entryInternal",
            )
        }
        val launcherMain = universe.mainAttributes["Main-Class"]?.trim()?.takeIf(String::isNotEmpty) ?: rawEntry
        return FrameworkContribution(
            entryClassInternal = entryInternal,
            launcherMainClass = launcherMain,
            defaultProfileName = "jvm-app",
        )
    }

    private fun extractAdvisoryLibraryContribution(
        universe: ClasspathUniverse,
        advisoryBlindSpots: MutableList<String>?,
    ): FrameworkContribution {
        val rootClasses = universe.appClassNames.ifEmpty { universe.libraryClassNames }
        val fallbackEntry =
            rootClasses.sorted().firstOrNull()
                ?: throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "No classes found in archive for advisory resilience inventory",
                )
        advisoryBlindSpots?.add(
            "No Main-Class or --entry-class specified; scanned ${rootClasses.size} archive class(es) as advisory library roots.",
        )
        return FrameworkContribution(
            entryClassInternal = fallbackEntry,
            launcherMainClass = fallbackEntry,
            defaultProfileName = "jvm-library-advisory",
            phaseARootClasses = rootClasses.toSet(),
        )
    }

    private fun verifySplitClassfileVersions(
        universe: ClasspathUniverse,
        maxMajor: Int,
        adapter: SbobFrameworkAdapter?,
        advisoryResilienceMode: Boolean,
        advisoryBlindSpots: MutableList<String>?,
    ) {
        var minLegacyAppMajor: Int? = null
        var maxLegacyAppMajor: Int? = null
        for (appClass in universe.appClassNames) {
            val bytes = requireClassBytes(universe, appClass, "Application")
            val major = readClassMajor(appClass, bytes)
            val isGenerated = adapter?.isFrameworkGeneratedAppClass(appClass, major, bytes) == true
            val minMajor =
                when {
                    advisoryResilienceMode -> MIN_LIB_CLASSFILE_MAJOR
                    isGenerated -> MIN_FRAMEWORK_GENERATED_MAJOR
                    else -> MIN_APP_CLASSFILE_MAJOR
                }
            validateMajorRange(appClass, "Application", major, minMajor, maxMajor)
            if (advisoryResilienceMode && major < MIN_APP_CLASSFILE_MAJOR) {
                minLegacyAppMajor = minOf(minLegacyAppMajor ?: major, major)
                maxLegacyAppMajor = maxOf(maxLegacyAppMajor ?: major, major)
            }
        }
        if (minLegacyAppMajor != null && maxLegacyAppMajor != null) {
            val range = if (minLegacyAppMajor == maxLegacyAppMajor) "$minLegacyAppMajor" else "$minLegacyAppMajor..$maxLegacyAppMajor"
            advisoryBlindSpots?.add(
                "Advisory resilience scan included legacy classfile major version(s) $range (below Java 21 baseline $MIN_APP_CLASSFILE_MAJOR).",
            )
        }
        for (libClass in universe.libraryClassNames) {
            val bytes = requireClassBytes(universe, libClass, "Library")
            val major = readClassMajor(libClass, bytes)
            validateMajorRange(libClass, "Library", major, MIN_LIB_CLASSFILE_MAJOR, maxMajor)
        }
        for (loaderClass in universe.loaderClassNames) {
            val bytes = requireClassBytes(universe, loaderClass, "Loader")
            val major = readClassMajor(loaderClass, bytes)
            validateMajorRange(loaderClass, "Loader", major, MIN_LIB_CLASSFILE_MAJOR, maxMajor)
        }
    }

    private fun requireClassBytes(
        universe: ClasspathUniverse,
        className: String,
        role: String,
    ): ByteArray =
        universe.findClassBytes(className)
            ?: throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION,
                "$role class '$className' is missing bytecode in archive",
            )

    private fun validateMajorRange(
        className: String,
        role: String,
        major: Int,
        minMajor: Int,
        maxMajor: Int,
    ) {
        if (major < minMajor || major > maxMajor) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION,
                "$role class '$className' has unsupported classfile major $major " +
                    "(expected $minMajor..$maxMajor)",
            )
        }
    }

    private fun readClassMajor(
        internalName: String,
        bytes: ByteArray,
    ): Int {
        val validMagic =
            bytes.size >= MIN_CLASSFILE_HEADER_BYTES &&
                bytes[0] == CLASS_MAGIC_0 &&
                bytes[1] == CLASS_MAGIC_1 &&
                bytes[2] == CLASS_MAGIC_2 &&
                bytes[MAJOR_MAGIC_B3_INDEX] == CLASS_MAGIC_3
        if (!validMagic) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION,
                "Invalid JVM classfile header in '$internalName'",
            )
        }
        return ((bytes[MAJOR_HI_INDEX].toInt() and BYTE_MASK) shl BYTE_SHIFT) or
            (bytes[MAJOR_LO_INDEX].toInt() and BYTE_MASK)
    }
}
