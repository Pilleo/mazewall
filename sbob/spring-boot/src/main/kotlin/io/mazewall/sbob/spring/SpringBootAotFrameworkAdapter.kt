package io.mazewall.sbob.spring

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.DiscoveredHttpEndpoint
import io.mazewall.sbob.core.FrameworkContribution
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.ReflectiveLookupWrapper
import io.mazewall.sbob.core.SbobFrameworkAdapter
import io.mazewall.sbob.core.ScopedEntrypointCandidate
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobPatternRenderer
import io.mazewall.sbob.schema.TriggerType
import io.mazewall.sbob.spring.internal.SpringLoggingConfigAnalyzer
import java.io.ByteArrayInputStream
import java.io.StringReader
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationValue
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.Properties
import java.util.jar.Manifest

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
        val existing = entries[SPRING_PROPS_PATH]
        entries[SPRING_PROPS_PATH] = mergeSpringAotProperty(existing)
    }

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean {
        val hasGeneratedMarker =
            "\$\$SpringCGLIB\$\$" in internalName ||
                "\$\$FastClassBySpringCGLIB\$\$" in internalName ||
                "__Accessor_" in internalName ||
                "__Instantiator_" in internalName ||
                "__BeanDefinitions" in internalName ||
                "__Autowiring" in internalName
        if (hasGeneratedMarker) {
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
        checkSpringPropertiesFlag(universe)

        val phaseAClasses = sortedSetOf(startClassInternal, aotInitializerInternal)
        val phaseAInstantiated = sortedSetOf<String>()
        addAotGeneratedCompanionClasses(universe, startClassInternal, phaseAClasses)
        addSpringResourceClasses(universe, phaseAClasses, phaseAInstantiated)

        val scanState = ScanState()
        val cf = ClassFile.of()
        for (className in universe.appClassNames) {
            val bytes = universe.findClassBytes(className) ?: continue
            scanClass(cf.parse(bytes), className, scanState)
        }

        val extraEffects =
            if (SpringLoggingConfigAnalyzer.writesLogFile(universe)) {
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            } else {
                emptySet()
            }
        val syntheticGlue = universe.appClassNames.filter(::isSpringAotGeneratedOwner).toSortedSet()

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
            runtimePropertiesResourcePaths = listOf(SPRING_PROPS_PATH, "spring.properties"),
            forbiddenJvmArgs = listOf("-Dspring.aot.enabled=false"),
            phaseARootClasses = phaseAClasses,
            phaseAInstantiatedClasses = phaseAInstantiated,
            steadyStateRootMethods = scanState.phaseBMethods,
            scopedCandidates = scanState.scopedCandidates,
            scheduledMethods = scanState.scheduledMethods,
            discoveredEndpoints = scanState.endpoints,
            additionalEffects = extraEffects,
            additionalLoggingXmlPaths =
                listOf(
                    "BOOT-INF/classes/logback-spring.xml",
                    "BOOT-INF/classes/logback.xml",
                    "BOOT-INF/classes/log4j2-spring.xml",
                    "BOOT-INF/classes/log4j2.xml",
                    "logback-spring.xml",
                    "log4j2-spring.xml",
                ),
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

    private fun isSpringArchiveEntries(entries: Map<String, ByteArray>): Boolean {
        val manifestBytes = entries["META-INF/MANIFEST.MF"]
        if (manifestBytes != null) {
            val attrs = Manifest(ByteArrayInputStream(manifestBytes)).mainAttributes
            if (attrs.getValue("Spring-Boot-Version") != null) {
                return true
            }
            if (attrs.getValue("Main-Class")?.startsWith("org.springframework.boot.loader.") == true) {
                return true
            }
        }
        return entries.keys.any { it.startsWith("BOOT-INF/classes/") && it.endsWith("$AOT_INITIALIZER_SUFFIX.class") }
    }

    private fun mergeSpringAotProperty(existing: ByteArray?): ByteArray {
        val props = Properties()
        if (existing != null) {
            props.load(ByteArrayInputStream(existing))
        }
        if (props.getProperty("spring.aot.enabled")?.trim()?.lowercase(Locale.ROOT) == "false") {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Explicit spring.aot.enabled=false in archive spring.properties conflicts with SBoB sealing",
            )
        }
        props.setProperty("spring.aot.enabled", "true")
        val sortedLines = props.stringPropertyNames().sorted().map { key -> "$key=${props.getProperty(key)}" }
        return sortedLines.joinToString("\n", postfix = "\n").toByteArray(StandardCharsets.UTF_8)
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

    private fun checkSpringPropertiesFlag(universe: ClasspathUniverse) {
        val bytes =
            universe.readResource(SPRING_PROPS_PATH)
                ?: universe.readResource("spring.properties")
                ?: return
        val props = Properties().apply { load(ByteArrayInputStream(bytes)) }
        val raw = props.getProperty("spring.aot.enabled")?.trim()?.lowercase(Locale.ROOT)
        if (raw == "false") {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "spring.aot.enabled=false is forbidden inside SBoB artifacts",
            )
        }
    }

    private fun addAotGeneratedCompanionClasses(
        universe: ClasspathUniverse,
        startClassInternal: String,
        target: MutableSet<String>,
    ) {
        val candidates = listOf("${startClassInternal}__BeanFactoryRegistrations")
        candidates.filter { universe.findClassBytes(it) != null }.forEach(target::add)
        for (name in universe.appClassNames) {
            if (name.endsWith("__BeanDefinitions") ||
                name.endsWith("__BeanFactoryRegistrations") ||
                name.endsWith("__Autowiring")
            ) {
                target.add(name)
            }
        }
    }

    private fun addSpringResourceClasses(
        universe: ClasspathUniverse,
        target: MutableSet<String>,
        instantiated: MutableSet<String>,
    ) {
        for (prefix in listOf("META-INF/spring/", "META-INF/spring.factories")) {
            collectResourceClasses(universe, prefix, target, instantiated)
        }
    }

    private fun collectResourceClasses(
        universe: ClasspathUniverse,
        prefix: String,
        target: MutableSet<String>,
        instantiated: MutableSet<String>,
    ) {
        for (path in universe.listResources(prefix)) {
            for (raw in universe.readAllResources(path)) {
                val text = String(raw, StandardCharsets.UTF_8)
                if (path.endsWith(".factories")) {
                    parseFactoriesToClasses(universe, text, target, instantiated)
                } else {
                    parseLinesToClasses(text, target)
                }
            }
        }
    }

    private fun parseFactoriesToClasses(
        universe: ClasspathUniverse,
        content: String,
        target: MutableSet<String>,
        instantiated: MutableSet<String>,
    ) {
        val props = Properties()
        props.load(StringReader(content))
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

    private fun scanClass(
        model: ClassModel,
        className: String,
        state: ScanState,
    ) {
        val classPrefixPaths = extractMappingPaths(readAnnotations(model))
        for (method in model.methods()) {
            val sig = MethodSignature(className, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString())
            inspectMethodAnnotations(sig, readAnnotations(method), classPrefixPaths, state)
        }
    }

    private fun inspectMethodAnnotations(
        sig: MethodSignature,
        anns: List<Annotation>,
        classPrefixPaths: List<String>,
        state: ScanState,
    ) {
        for (ann in anns) {
            val desc = ann.classSymbol().descriptorString()
            when {
                desc == DESC_SPRING_AI_TOOL -> {
                    state.phaseBMethods.add(sig)
                    state.scopedCandidates.add(ScopedEntrypointCandidate(sig.toString(), sig, TriggerType.AI_TOOL, null))
                }
                desc in requestMappingHttpMethods -> recordHttpHandler(sig, ann, desc, classPrefixPaths, state)
                desc in messageListenerAnnotations -> {
                    state.phaseBMethods.add(sig)
                    state.scopedCandidates.add(ScopedEntrypointCandidate(sig.toString(), sig, TriggerType.MESSAGE_LISTENER, null))
                }
                desc == DESC_SCHEDULED -> {
                    state.phaseBMethods.add(sig)
                    state.scheduledMethods.add(sig)
                }
            }
        }
    }

    private fun recordHttpHandler(
        sig: MethodSignature,
        ann: Annotation,
        annDesc: String,
        classPrefixes: List<String>,
        state: ScanState,
    ) {
        state.phaseBMethods.add(sig)
        val methodPaths = extractMappingPaths(listOf(ann)).ifEmpty { listOf("") }
        val prefixes = classPrefixes.ifEmpty { listOf("") }
        val httpMethods = resolveHttpMethods(ann, annDesc)
        for (prefix in prefixes) {
            for (suffix in methodPaths) {
                val combined = "${prefix.trimEnd('/')}/${suffix.trimStart('/')}".trimEnd('/')
                val pattern = SbobPatternRenderer.formatHttpEndpoint(0, combined.ifEmpty { "/" })
                state.endpoints.add(DiscoveredHttpEndpoint(pattern, httpMethods, sig))
            }
        }
        state.scopedCandidates.add(ScopedEntrypointCandidate(sig.toString(), sig, TriggerType.WEB_ENDPOINT, null))
    }

    private fun resolveHttpMethods(
        ann: Annotation,
        annDesc: String,
    ): List<String> {
        val fixed = requestMappingHttpMethods[annDesc].orEmpty()
        if (fixed.isNotEmpty()) {
            return fixed
        }
        return extractEnumArray(ann, "method").ifEmpty { listOf("GET") }
    }

    private fun extractMappingPaths(anns: List<Annotation>): List<String> {
        val result = mutableListOf<String>()
        for (ann in anns) {
            if (ann.classSymbol().descriptorString() in requestMappingHttpMethods) {
                result.addAll(extractStringArray(ann, "path"))
                result.addAll(extractStringArray(ann, "value"))
            }
        }
        return result.distinct()
    }

    private fun extractStringArray(
        ann: Annotation,
        key: String,
    ): List<String> {
        val elem = ann.elements().firstOrNull { it.name().equalsString(key) } ?: return emptyList()
        val arr = elem.value() as? AnnotationValue.OfArray ?: return emptyList()
        return arr.values().mapNotNull { (it as? AnnotationValue.OfString)?.stringValue() }
    }

    private fun extractEnumArray(
        ann: Annotation,
        key: String,
    ): List<String> {
        val elem = ann.elements().firstOrNull { it.name().equalsString(key) } ?: return emptyList()
        val arr = elem.value() as? AnnotationValue.OfArray ?: return emptyList()
        return arr.values().mapNotNull { (it as? AnnotationValue.OfEnum)?.constantName()?.stringValue() }
    }

    private fun readAnnotations(model: ClassModel): List<Annotation> {
        val vis = model.findAttribute(Attributes.runtimeVisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        val invis = model.findAttribute(Attributes.runtimeInvisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        return vis + invis
    }

    private fun readAnnotations(method: MethodModel): List<Annotation> {
        val vis = method.findAttribute(Attributes.runtimeVisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        val invis = method.findAttribute(Attributes.runtimeInvisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        return vis + invis
    }

    private fun isSpringAotGeneratedOwner(owner: String): Boolean =
        owner.contains("__BeanDefinitions") ||
            owner.contains("__Autowiring") ||
            owner.contains("__BeanFactoryRegistrations") ||
            owner.contains(AOT_INITIALIZER_SUFFIX) ||
            owner.contains("\$\$SpringCGLIB\$\$")

    private class ScanState {
        val phaseBMethods = sortedSetOf<MethodSignature>()
        val scopedCandidates = mutableListOf<ScopedEntrypointCandidate>()
        val endpoints = mutableListOf<DiscoveredHttpEndpoint>()
        val scheduledMethods = sortedSetOf<MethodSignature>()
    }

    public companion object {
        public const val ADAPTER_ID: String = "spring-boot-aot"
        public const val ADAPTER_PRIORITY: Int = 100

        private const val DEFAULT_BOOT_VERSION = "4.2.0"
        private const val MIN_SPRING_BOOT_MAJOR = 4
        private const val MIN_APP_CLASSFILE_MAJOR = 65
        private const val MIN_CGLIB_CLASSFILE_MAJOR = 52
        private const val SPRING_PROPS_PATH = "BOOT-INF/classes/spring.properties"
        private const val AOT_INITIALIZER_SUFFIX = "__ApplicationContextInitializer"
        private const val PROPERTIES_LAUNCHER = "org.springframework.boot.loader.launch.PropertiesLauncher"
        private const val LEGACY_PROPERTIES_LAUNCHER = "org.springframework.boot.loader.PropertiesLauncher"
        private const val SPRING_CGLIB_FACTORY = "org/springframework/cglib/proxy/Factory"
        private const val SYNTHESIZED_ANNOTATION = "org/springframework/core/annotation/SynthesizedAnnotation"
        private const val SPRING_CLASS_UTILS = "org/springframework/util/ClassUtils"
        private const val RATCHET_LISTENER_OWNER = "io/mazewall/sbob/spring/SbobStageK1RatchetListener"
        private const val DESC_SPRING_AI_TOOL = "Lorg/springframework/ai/tool/annotation/Tool;"
        private const val DESC_SCHEDULED = "Lorg/springframework/scheduling/annotation/Scheduled;"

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

        private val requestMappingHttpMethods =
            mapOf(
                "Lorg/springframework/web/bind/annotation/RequestMapping;" to emptyList(),
                "Lorg/springframework/web/bind/annotation/GetMapping;" to listOf("GET"),
                "Lorg/springframework/web/bind/annotation/PostMapping;" to listOf("POST"),
                "Lorg/springframework/web/bind/annotation/PutMapping;" to listOf("PUT"),
                "Lorg/springframework/web/bind/annotation/DeleteMapping;" to listOf("DELETE"),
                "Lorg/springframework/web/bind/annotation/PatchMapping;" to listOf("PATCH"),
            )

        private val messageListenerAnnotations =
            setOf(
                "Lorg/springframework/kafka/annotation/KafkaListener;",
                "Lorg/springframework/amqp/rabbit/annotation/RabbitListener;",
                "Lorg/springframework/jms/annotation/JmsListener;",
                "Lio/awspring/cloud/sqs/annotation/SqsListener;",
            )
    }
}
