package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import java.io.ByteArrayInputStream
import java.lang.classfile.ClassFile
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Stage 0 fail-closed contract verifier ("No Contract, No SBoB").
 */
internal object ContractValidator {
    private const val MIN_APP_CLASSFILE_MAJOR = 65
    private const val MIN_CGLIB_CLASSFILE_MAJOR = 52
    private const val MIN_LIB_CLASSFILE_MAJOR = 45
    private const val MIN_SPRING_BOOT_MAJOR = 4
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
    private const val SPRING_CGLIB_FACTORY = "org/springframework/cglib/proxy/Factory"
    private const val PROPERTIES_LAUNCHER = "org.springframework.boot.loader.launch.PropertiesLauncher"
    private const val LEGACY_PROPERTIES_LAUNCHER = "org.springframework.boot.loader.PropertiesLauncher"
    private val allowedLaunchers = setOf(
        "org.springframework.boot.loader.launch.JarLauncher",
        "org.springframework.boot.loader.launch.WarLauncher",
    )

    data class ValidatedContract(
        val startClassInternal: String,
        val aotInitializerInternal: String,
        val springBootVersion: String,
        val launcherMainClass: String,
    )

    fun validate(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        jdkIndex: JdkRuntimeIndex,
    ): ValidatedContract {
        universe.validateHygiene()
        val (launcherMain, bootVersion) = validatePackagingAndManifest(universe, options)
        val startClassInternal = resolveStartClass(universe)
        val aotInitializerInternal = resolveAotInitializer(universe, startClassInternal)
        checkSpringPropertiesFlag(universe)
        verifySplitClassfileVersions(universe, options.maxClassfileMajor)
        if (!jdkIndex.classExists("java/lang/Object")) {
            throw SbobFailureException(ExitCode.ERR_INVALID_JDK_IMAGE, "Target JDK missing java/lang/Object")
        }
        return ValidatedContract(
            startClassInternal = startClassInternal,
            aotInitializerInternal = aotInitializerInternal,
            springBootVersion = bootVersion,
            launcherMainClass = launcherMain,
        )
    }

    private fun validatePackagingAndManifest(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): Pair<String, String> {
        if (options.packagingLayout == PackagingLayout.NATIVE_BINARY) {
            val ver = universe.mainAttributes["Spring-Boot-Version"] ?: "4.2.0"
            return "native" to validateSpringBootVersion(ver)
        }
        val mainClass = universe.mainAttributes["Main-Class"]
            ?: throw SbobFailureException(ExitCode.ERR_UNSUPPORTED_LAUNCHER, "Missing Main-Class in META-INF/MANIFEST.MF")
        validateLauncherClass(mainClass)
        val bootVersion = universe.mainAttributes["Spring-Boot-Version"]
            ?: throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_SPRING_BOOT,
                "Missing Spring-Boot-Version in META-INF/MANIFEST.MF",
            )
        return mainClass to validateSpringBootVersion(bootVersion)
    }

    private fun validateLauncherClass(mainClass: String) {
        if (mainClass == PROPERTIES_LAUNCHER || mainClass == LEGACY_PROPERTIES_LAUNCHER) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_LAUNCHER,
                "PropertiesLauncher is rejected because -Dloader.path allows external classpath injection",
            )
        }
        if (mainClass !in allowedLaunchers) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_LAUNCHER,
                "Unsupported Main-Class '$mainClass'; expected JarLauncher or WarLauncher",
            )
        }
    }

    private fun validateSpringBootVersion(rawVersion: String): String {
        val majorToken = rawVersion.substringBefore('.').trim()
        val major = majorToken.toIntOrNull()
            ?: throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_SPRING_BOOT,
                "Unparseable Spring-Boot-Version '$rawVersion'",
            )
        if (major < MIN_SPRING_BOOT_MAJOR) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_SPRING_BOOT,
                "Spring Boot $rawVersion is unsupported; minimum required is 4.0.0",
            )
        }
        return rawVersion
    }

    private fun resolveStartClass(universe: ClasspathUniverse): String {
        val dotName = universe.mainAttributes["Start-Class"]
            ?: throw SbobFailureException(
                ExitCode.ERR_MISSING_SPRING_AOT,
                "Missing Start-Class manifest attribute",
            )
        val internal = dotName.replace('.', '/')
        if (universe.findClassBytes(internal) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_SPRING_AOT,
                "Start-Class bytecode not found in archive: $internal",
            )
        }
        return internal
    }

    private fun resolveAotInitializer(
        universe: ClasspathUniverse,
        startClassInternal: String,
    ): String {
        val aotName = "${startClassInternal}__ApplicationContextInitializer"
        if (universe.findClassBytes(aotName) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_SPRING_AOT,
                "Spring AOT artifact missing ($aotName). Run processAot / process-aot before SBoB generation.",
            )
        }
        return aotName
    }

    private fun checkSpringPropertiesFlag(universe: ClasspathUniverse) {
        val bytes =
            universe.readResource("BOOT-INF/classes/spring.properties")
                ?: universe.readResource("spring.properties")
                ?: return
        val props = Properties().apply { load(ByteArrayInputStream(bytes)) }
        val raw = props.getProperty("spring.aot.enabled")?.trim()?.lowercase(java.util.Locale.ROOT)
        if (raw == "false") {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_SPRING_AOT,
                "spring.aot.enabled=false is forbidden inside SBoB artifacts",
            )
        }
    }

    private fun verifySplitClassfileVersions(
        universe: ClasspathUniverse,
        maxMajor: Int,
    ) {
        for (appClass in universe.appClassNames) {
            val bytes = universe.findClassBytes(appClass) ?: continue
            val major = readClassMajor(appClass, bytes)
            val minMajor = if (isSpringAotGeneratedClass(appClass, major, bytes)) MIN_CGLIB_CLASSFILE_MAJOR else MIN_APP_CLASSFILE_MAJOR
            if (major < minMajor || major > maxMajor) {
                throw SbobFailureException(
                    ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION,
                    "Application class '$appClass' has unsupported classfile major $major " +
                        "(expected $minMajor..$maxMajor)",
                )
            }
        }
        for (libClass in universe.libraryClassNames) {
            val bytes = universe.findClassBytes(libClass) ?: continue
            val major = readClassMajor(libClass, bytes)
            if (major < MIN_LIB_CLASSFILE_MAJOR || major > maxMajor) {
                throw SbobFailureException(
                    ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION,
                    "Library class '$libClass' has unsupported classfile major $major " +
                        "(expected $MIN_LIB_CLASSFILE_MAJOR..$maxMajor)",
                )
            }
        }
    }

    private fun isSpringAotGeneratedClass(
        internalName: String,
        major: Int,
        bytes: ByteArray,
    ): Boolean {
        val hasGeneratedMarker =
            "\$\$SpringCGLIB\$\$" in internalName ||
                "\$\$FastClassBySpringCGLIB\$\$" in internalName ||
                "__Accessor_" in internalName ||
                "__Instantiator_" in internalName
        if (hasGeneratedMarker) {
            return true
        }
        if (major !in MIN_CGLIB_CLASSFILE_MAJOR until MIN_APP_CLASSFILE_MAJOR) {
            return false
        }
        return try {
            ClassFile
                .of()
                .parse(bytes)
                .interfaces()
                .any { it.asInternalName() == SPRING_CGLIB_FACTORY }
        } catch (_: IllegalArgumentException) {
            false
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
