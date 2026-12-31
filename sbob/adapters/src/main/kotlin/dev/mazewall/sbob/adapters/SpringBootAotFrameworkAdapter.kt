package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.adapters.internal.SpringBootAnnotationExtractor
import dev.mazewall.sbob.adapters.internal.SpringLoggingConfigAnalyzer
import dev.mazewall.sbob.adapters.internal.SpringPropertiesMergeSupport
import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.ReflectiveLookupWrapper
import dev.mazewall.sbob.core.SbobFrameworkAdapter
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * `ServiceLoader`-registered [SbobFrameworkAdapter] encapsulating all Spring Boot 4 AOT
 * contract checks, `spring.properties` pre-seal injection, AOT bean/handler root extraction,
 * and Spring-specific logging descriptor inspection outside `:sbob:core`.
 */
public class SpringBootAotFrameworkAdapter : SbobFrameworkAdapter {
    override val id: String = ADAPTER_ID
    override val priority: Int = ADAPTER_PRIORITY

    override fun matches(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): Boolean {
        if ("Spring-Boot-Version" in universe.mainAttributes) {
            return true
        }
        if (universe.mainAttributes["Main-Class"]?.startsWith("org.springframework.boot.loader.") == true) {
            return true
        }
        return options.packagingLayout == PackagingLayout.NATIVE_BINARY &&
            universe.appClassNames.any { it.endsWith(AOT_INITIALIZER_SUFFIX) }
    }

    override fun preparePreSealEntries(
        entries: MutableMap<String, ByteArray>,
        options: GeneratorOptions,
    ) {
        if (!options.embedFrameworkProperties || !isSpringArchiveEntries(entries)) {
            return
        }
        val springPropsPath = "${SpringPropertiesMergeSupport.detectClassesPrefix(entries)}spring.properties"
        val existing = entries[springPropsPath]
        entries[springPropsPath] = SpringPropertiesMergeSupport.mergeSpringAotProperty(existing, springPropsPath)
    }

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean {
        if (SpringBootAnnotationExtractor.isSpringAotGeneratedClassName(internalName)) {
            return true
        }
        if (classfileMajor !in MIN_CGLIB_CLASSFILE_MAJOR until MIN_APP_CLASSFILE_MAJOR) {
            return false
        }
        return try {
            ClassFile
                .of()
                .parse(classBytes)
                .interfaces()
                .any { it.asInternalName() == SPRING_CGLIB_FACTORY }
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    override fun extract(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): FrameworkContribution {
        val (launcherMain, bootVersion) = validatePackagingAndManifest(universe, options)
        val startClassInternal = resolveStartClass(universe, options)
        val aotInitializerInternal = resolveAotInitializer(universe, startClassInternal)
        SpringPropertiesMergeSupport.checkSpringPropertiesFlag(universe)

        val phaseAClasses = sortedSetOf(startClassInternal, aotInitializerInternal)
        val phaseAInstantiated = sortedSetOf<String>()
        addAotGeneratedCompanionClasses(universe, startClassInternal, phaseAClasses)
        addSpringResourceClasses(universe, phaseAClasses, phaseAInstantiated)

        val parsedClasses = parseAppClasses(universe)
        val scanState = SpringBootAnnotationExtractor.scanAll(parsedClasses)

        val extraEffects =
            if (SpringLoggingConfigAnalyzer.writesLogFile(universe)) {
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            } else {
                emptySet()
            }
        val syntheticGlue =
            universe.appClassNames
                .filter(SpringBootAnnotationExtractor::isSpringAotGeneratedClassName)
                .toSortedSet()

        return FrameworkContribution(
            entryClassInternal = startClassInternal,
            launcherMainClass = launcherMain,
            defaultProfileName = if (options.packagingLayout == PackagingLayout.NATIVE_BINARY) "spring-native-app" else "spring-boot-app",
            frameworkMetadata =
                linkedMapOf(
                    "aotInitializer" to aotInitializerInternal,
                    "framework" to ADAPTER_ID,
                    "frameworkVersion" to bootVersion,
                ),
            requiredRuntimeProperties = mapOf("spring.aot.enabled" to "true"),
            runtimePropertiesResourcePaths = SpringPropertiesMergeSupport.allSpringPropsPaths,
            forbiddenJvmArgs = listOf("-Dspring.aot.enabled=false"),
            phaseARootClasses = phaseAClasses,
            phaseAInstantiatedClasses = phaseAInstantiated,
            steadyStateRootMethods = scanState.phaseBMethods,
            scopedCandidates = scanState.scopedCandidates,
            scheduledMethods = scanState.scheduledMethods,
            discoveredEndpoints = scanState.endpoints,
            additionalEffects = extraEffects,
            additionalLoggingXmlPaths = loggingXmlPaths,
            synthesizedAnnotationInterfaces = setOf(SYNTHESIZED_ANNOTATION),
            isolatedBuildToolClassPrefixes = isolatedBuildToolPrefixes,
            exemptReflectiveBootstrapOwners = setOf(RATCHET_LISTENER_OWNER),
            reflectiveLookupWrappers =
                listOf(
                    ReflectiveLookupWrapper(
                        ownerInternal = SPRING_CLASS_UTILS,
                        lookupMethods = setOf("forName", "isPresent", "resolveClassName"),
                        presenceCheckMethods = setOf("isPresent"),
                    ),
                ),
            syntheticGlueClasses = syntheticGlue,
        )
    }

    private fun parseAppClasses(universe: ClasspathUniverse): Map<String, ClassModel> {
        val cf = ClassFile.of()
        val parsed = LinkedHashMap<String, ClassModel>(universe.appClassNames.size)
        for (className in universe.appClassNames) {
            val bytes = universe.findClassBytes(className) ?: continue
            parsed[className] =
                try {
                    cf.parse(bytes)
                } catch (ex: IllegalArgumentException) {
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_INPUT,
                        "Corrupt classfile '$className': ${ex.message.orEmpty()}",
                        cause = ex,
                    )
                }
        }
        return parsed
    }

    private fun isSpringArchiveEntries(entries: Map<String, ByteArray>): Boolean {
        val manifestBytes = entries["META-INF/MANIFEST.MF"]
        if (manifestBytes != null) {
            val attrs = SpringPropertiesMergeSupport.parseManifestSafe(manifestBytes).mainAttributes
            if (attrs.getValue("Spring-Boot-Version") != null) {
                return true
            }
            if (attrs.getValue("Main-Class")?.startsWith("org.springframework.boot.loader.") == true) {
                return true
            }
        }
        return entries.keys.any { key ->
            (
                key.startsWith(SpringPropertiesMergeSupport.BOOT_INF_CLASSES) ||
                    key.startsWith(SpringPropertiesMergeSupport.WEB_INF_CLASSES)
            ) &&
                key.endsWith("$AOT_INITIALIZER_SUFFIX.class")
        }
    }

    private fun validatePackagingAndManifest(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): Pair<String, String> {
        if (options.packagingLayout == PackagingLayout.NATIVE_BINARY) {
            val ver = universe.mainAttributes["Spring-Boot-Version"] ?: DEFAULT_BOOT_VERSION
            return "native" to validateSpringBootVersion(ver)
        }
        val mainClass =
            universe.mainAttributes["Main-Class"]
                ?: throw SbobFailureException(ExitCode.ERR_UNSUPPORTED_LAUNCHER, "Missing Main-Class in META-INF/MANIFEST.MF")
        validateLauncherClass(mainClass)
        val bootVersion =
            universe.mainAttributes["Spring-Boot-Version"]
                ?: throw SbobFailureException(
                    ExitCode.ERR_UNSUPPORTED_FRAMEWORK_CONTRACT,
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
        val major =
            majorToken.toIntOrNull()
                ?: throw SbobFailureException(
                    ExitCode.ERR_UNSUPPORTED_FRAMEWORK_CONTRACT,
                    "Unparseable Spring-Boot-Version '$rawVersion'",
                )
        if (major < MIN_SPRING_BOOT_MAJOR) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_FRAMEWORK_CONTRACT,
                "Spring Boot $rawVersion is unsupported; minimum required is 4.0.0",
            )
        }
        return rawVersion
    }

    private fun resolveStartClass(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): String {
        val dotName =
            universe.mainAttributes["Start-Class"]?.takeIf(String::isNotBlank)
                ?: options.entryClass?.takeIf(String::isNotBlank)
                ?: universe.mainAttributes["Main-Class"]?.takeIf {
                    options.packagingLayout == PackagingLayout.NATIVE_BINARY && it.isNotBlank()
                }
                ?: throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "Missing Start-Class manifest attribute",
                )
        val internal = dotName.replace('.', '/')
        if (universe.findClassBytes(internal) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Start-Class bytecode not found in archive: $internal",
            )
        }
        return internal
    }

    private fun resolveAotInitializer(
        universe: ClasspathUniverse,
        startClassInternal: String,
    ): String {
        val aotName = "$startClassInternal$AOT_INITIALIZER_SUFFIX"
        if (universe.findClassBytes(aotName) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Spring AOT artifact missing ($aotName). Run processAot / process-aot before SBoB generation.",
            )
        }
        return aotName
    }

    private fun addAotGeneratedCompanionClasses(
        universe: ClasspathUniverse,
        startClassInternal: String,
        target: MutableSet<String>,
    ) {
        val startRegistrations = "${startClassInternal}__BeanFactoryRegistrations"
        if (universe.findClassBytes(startRegistrations) != null) {
            target.add(startRegistrations)
        }
        for (name in universe.appClassNames) {
            if (SpringBootAnnotationExtractor.isSpringAotCompanionClassName(name)) {
                target.add(name)
            }
        }
    }

    private fun addSpringResourceClasses(
        universe: ClasspathUniverse,
        target: MutableSet<String>,
        instantiated: MutableSet<String>,
    ) {
        for (path in universe.listResources(SPRING_DIR_PREFIX)) {
            if (!path.startsWith(SPRING_DIR_PREFIX)) {
                continue
            }
            for (raw in universe.readAllResources(path)) {
                val text = String(raw, StandardCharsets.UTF_8)
                if (path.endsWith(".factories")) {
                    parseFactoriesToClasses(universe, text, path, target, instantiated)
                } else {
                    parseLinesToClasses(text, target)
                }
            }
        }
        for (raw in universe.readAllResources(SPRING_FACTORIES_PATH)) {
            parseFactoriesToClasses(universe, String(raw, StandardCharsets.UTF_8), SPRING_FACTORIES_PATH, target, instantiated)
        }
    }

    private fun parseFactoriesToClasses(
        universe: ClasspathUniverse,
        content: String,
        sourcePath: String,
        target: MutableSet<String>,
        instantiated: MutableSet<String>,
    ) {
        val props = SpringPropertiesMergeSupport.loadPropertiesFromString(content, sourcePath)
        for (key in props.stringPropertyNames()) {
            if (key in excludedAotFactoryKeys) {
                continue
            }
            val rawValue = props.getProperty(key).orEmpty()
            for (token in rawValue.split(',')) {
                val internal = token.trim().takeIf { it.isNotEmpty() && !it.contains(' ') }?.replace('.', '/')
                if (internal != null && universe.findClassBytes(internal) != null) {
                    target.add(internal)
                    instantiated.add(internal)
                }
            }
        }
    }

    private fun parseLinesToClasses(
        content: String,
        target: MutableSet<String>,
    ) {
        for (rawLine in content.lineSequence()) {
            val clean = rawLine.substringBefore('#').trim()
            if (clean.isEmpty() || clean.startsWith("[")) {
                continue
            }
            val eqIdx = clean.indexOf('=')
            val tokens = if (eqIdx > 0) clean.substring(eqIdx + 1).split(',') else listOf(clean)
            tokens
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.contains(' ') }
                .forEach { dot -> target.add(dot.replace('.', '/')) }
        }
    }

    public companion object {
        public const val ADAPTER_ID: String = "spring-boot-aot"
        public const val ADAPTER_PRIORITY: Int = 100

        private const val DEFAULT_BOOT_VERSION = "4.2.0"
        private const val MIN_SPRING_BOOT_MAJOR = 4
        private const val MIN_APP_CLASSFILE_MAJOR = 65
        private const val MIN_CGLIB_CLASSFILE_MAJOR = 52
        private const val AOT_INITIALIZER_SUFFIX = "__ApplicationContextInitializer"
        private const val PROPERTIES_LAUNCHER = "org.springframework.boot.loader.launch.PropertiesLauncher"
        private const val LEGACY_PROPERTIES_LAUNCHER = "org.springframework.boot.loader.PropertiesLauncher"
        private const val SPRING_CGLIB_FACTORY = "org/springframework/cglib/proxy/Factory"
        private const val SYNTHESIZED_ANNOTATION = "org/springframework/core/annotation/SynthesizedAnnotation"
        private const val SPRING_CLASS_UTILS = "org/springframework/util/ClassUtils"
        private const val RATCHET_LISTENER_OWNER = "dev/mazewall/sbob/spring/SbobStageK1RatchetListener"
        private const val SPRING_DIR_PREFIX = "META-INF/spring/"
        private const val SPRING_FACTORIES_PATH = "META-INF/spring.factories"

        private val loggingXmlPaths =
            listOf(
                "BOOT-INF/classes/logback-spring.xml",
                "BOOT-INF/classes/logback.xml",
                "BOOT-INF/classes/log4j2-spring.xml",
                "BOOT-INF/classes/log4j2.xml",
                "WEB-INF/classes/logback-spring.xml",
                "WEB-INF/classes/logback.xml",
                "WEB-INF/classes/log4j2-spring.xml",
                "WEB-INF/classes/log4j2.xml",
                "logback-spring.xml",
                "log4j2-spring.xml",
            )

        private val allowedLaunchers =
            setOf(
                "org.springframework.boot.loader.launch.JarLauncher",
                "org.springframework.boot.loader.launch.WarLauncher",
            )

        private val isolatedBuildToolPrefixes =
            setOf(
                "org/springframework/boot/SpringApplicationAotProcessor",
                "org/springframework/context/aot/AbstractAotProcessor",
            )

        private val excludedAotFactoryKeys =
            setOf(
                "org.springframework.aot.hint.RuntimeHintsRegistrar",
                "org.springframework.beans.factory.aot.BeanFactoryInitializationAotProcessor",
                "org.springframework.beans.factory.aot.BeanRegistrationAotProcessor",
                "org.springframework.context.aot.ApplicationContextAotGenerator",
            )
    }
}
