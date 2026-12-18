package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobPatternRenderer
import io.mazewall.sbob.schema.SbobWaivers
import io.mazewall.sbob.schema.TriggerType
import java.io.StringReader
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationValue
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel
import java.nio.charset.StandardCharsets
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Extracts Spring Boot 4 AOT initialization roots, steady-state handler roots, HTTP endpoints,
 * `@SbobScope` / `@Tool` enclaves, and `@SbobReflectiveCaller` bindings from bytecode and metadata.
 */
internal object AotBeanGraphExtractor {
    private const val DESC_SBOB_REFLECTIVE = "Lio/mazewall/sbob/annotations/SbobReflectiveCaller;"
    private const val DESC_SBOB_SCOPE = "Lio/mazewall/sbob/annotations/SbobScope;"
    private const val DESC_SPRING_AI_TOOL = "Lorg/springframework/ai/tool/annotation/Tool;"
    private const val SERVICES_PREFIX = "META-INF/services/"
    private const val DESC_SCHEDULED = "Lorg/springframework/scheduling/annotation/Scheduled;"

    private val excludedAotFactoryKeys = setOf(
        "org.springframework.aot.hint.RuntimeHintsRegistrar",
        "org.springframework.beans.factory.aot.BeanFactoryInitializationAotProcessor",
        "org.springframework.beans.factory.aot.BeanRegistrationAotProcessor",
        "org.springframework.context.aot.ApplicationContextAotGenerator",
    )

    private val requestMappingHttpMethods = mapOf(
        "Lorg/springframework/web/bind/annotation/RequestMapping;" to emptyList(),
        "Lorg/springframework/web/bind/annotation/GetMapping;" to listOf("GET"),
        "Lorg/springframework/web/bind/annotation/PostMapping;" to listOf("POST"),
        "Lorg/springframework/web/bind/annotation/PutMapping;" to listOf("PUT"),
        "Lorg/springframework/web/bind/annotation/DeleteMapping;" to listOf("DELETE"),
        "Lorg/springframework/web/bind/annotation/PatchMapping;" to listOf("PATCH"),
    )

    private val messageListenerAnnotations = setOf(
        "Lorg/springframework/kafka/annotation/KafkaListener;",
        "Lorg/springframework/amqp/rabbit/annotation/RabbitListener;",
        "Lorg/springframework/jms/annotation/JmsListener;",
        "Lio/awspring/cloud/sqs/annotation/SqsListener;",
    )

    data class ScopedCandidate(
        val id: String,
        val method: MethodSignature,
        val triggerType: TriggerType,
        val explicitAllowedEffects: Set<JvmEffect>?,
    )

    data class DiscoveredEndpoint(
        val endpointPattern: String,
        val methods: List<String>,
        val handlerMethod: MethodSignature,
    )

    data class ExtractedAotGraph(
        val phaseARootClasses: Set<String>,
        val phaseBRootMethods: Set<MethodSignature>,
        val phaseBRootClasses: Set<String>,
        val reflectiveCallerBindings: Map<MethodSignature, List<String>>,
        val scopedCandidates: List<ScopedCandidate>,
        val httpEndpoints: List<DiscoveredEndpoint>,
        /** `META-INF/services` provider classes, instantiated in both passes so `ServiceLoader` dispatch resolves. */
        val serviceProviderClasses: Set<String> = emptySet(),
        val phaseAInstantiatedClasses: Set<String> = emptySet(),
    )

    fun extract(
        universe: ClasspathUniverse,
        contract: ContractValidator.ValidatedContract,
    ): ExtractedAotGraph {
        val phaseAClasses = sortedSetOf(contract.startClassInternal, contract.aotInitializerInternal)
        val phaseAInstantiated = sortedSetOf<String>()
        addAotGeneratedCompanionClasses(universe, contract.startClassInternal, phaseAClasses)
        addSpringResourceClasses(universe, phaseAClasses, phaseAInstantiated)
        val serviceProviders = sortedSetOf<String>()
        collectResourceClasses(universe, SERVICES_PREFIX, serviceProviders, null)

        val state = ScanState()
        val cf = ClassFile.of()
        for (className in universe.appClassNames) {
            val bytes = universe.findClassBytes(className) ?: continue
            scanClass(cf.parse(bytes), className, state)
        }
        return ExtractedAotGraph(
            phaseARootClasses = phaseAClasses,
            phaseBRootMethods = state.phaseBMethods,
            phaseBRootClasses = state.phaseBClasses,
            reflectiveCallerBindings = state.reflectiveBindings,
            scopedCandidates = state.scopedCandidates,
            httpEndpoints = state.endpoints,
            serviceProviderClasses = serviceProviders,
            phaseAInstantiatedClasses = phaseAInstantiated,
        )
    }

    private fun addAotGeneratedCompanionClasses(
        universe: ClasspathUniverse,
        startClassInternal: String,
        target: MutableSet<String>,
    ) {
        val candidates = listOf(
            "${startClassInternal}__BeanDefinitions",
            "${startClassInternal}__BeanFactoryRegistrations",
        )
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
        for (prefix in listOf("META-INF/spring/", "META-INF/spring.factories", SERVICES_PREFIX)) {
            collectResourceClasses(universe, prefix, target, instantiated)
        }
    }

    private fun collectResourceClasses(
        universe: ClasspathUniverse,
        prefix: String,
        target: MutableSet<String>,
        instantiated: MutableSet<String>?,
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
        instantiated: MutableSet<String>?,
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
                    instantiated?.add(internal)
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
            val tokens =
                if (eqIdx > 0) {
                    clean.substring(eqIdx + 1).split(',')
                } else {
                    listOf(clean)
                }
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
        val classAnns = readAnnotations(model)
        val classPrefixPaths = extractMappingPaths(classAnns)
        for (method in model.methods()) {
            val methodName = method.methodName().stringValue()
            val desc = method.methodTypeSymbol().descriptorString()
            val sig = MethodSignature(className, methodName, desc)
            val methodAnns = readAnnotations(method)
            inspectMethodAnnotations(sig, methodAnns, classPrefixPaths, state)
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
                desc == DESC_SBOB_REFLECTIVE -> {
                    state.reflectiveBindings[sig] = extractAllowedTargets(ann)
                }
                desc == DESC_SBOB_SCOPE -> {
                    val customId = extractStringElement(ann, "id")?.takeIf { it.isNotEmpty() } ?: sig.toString()
                    val effects = extractEffectArray(ann, "allowedEffects")
                    state.scopedCandidates.add(
                        ScopedCandidate(customId, sig, TriggerType.SBOB_SCOPE, effects),
                    )
                }
                desc == DESC_SPRING_AI_TOOL -> {
                    state.phaseBMethods.add(sig)
                    state.phaseBClasses.add(sig.owner)
                    state.scopedCandidates.add(
                        ScopedCandidate(sig.toString(), sig, TriggerType.SPRING_AI_TOOL, null),
                    )
                }
                desc in requestMappingHttpMethods -> {
                    recordHttpHandler(sig, ann, desc, classPrefixPaths, state)
                }
                desc in messageListenerAnnotations -> {
                    state.phaseBMethods.add(sig)
                    state.phaseBClasses.add(sig.owner)
                    state.scopedCandidates.add(
                        ScopedCandidate(sig.toString(), sig, TriggerType.MESSAGE_LISTENER, null),
                    )
                }
                desc == DESC_SCHEDULED -> {
                    state.phaseBMethods.add(sig)
                    state.phaseBClasses.add(sig.owner)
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
        state.phaseBClasses.add(sig.owner)
        val methodPaths = extractMappingPaths(listOf(ann)).ifEmpty { listOf("") }
        val prefixes = classPrefixes.ifEmpty { listOf("") }
        val httpMethods = resolveHttpMethods(ann, annDesc)
        for (prefix in prefixes) {
            for (suffix in methodPaths) {
                val combined = "${prefix.trimEnd('/')}/${suffix.trimStart('/')}".trimEnd('/')
                val pattern = SbobPatternRenderer.formatHttpEndpoint(0, combined.ifEmpty { "/" })
                state.endpoints.add(DiscoveredEndpoint(pattern, httpMethods, sig))
            }
        }
        state.scopedCandidates.add(
            ScopedCandidate(sig.toString(), sig, TriggerType.WEB_ENDPOINT, null),
        )
    }

    private fun resolveHttpMethods(
        ann: Annotation,
        annDesc: String,
    ): List<String> {
        val fixed = requestMappingHttpMethods[annDesc].orEmpty()
        if (fixed.isNotEmpty()) {
            return fixed
        }
        val explicit = extractEnumArray(ann, "method")
        return explicit.ifEmpty { listOf("GET") }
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

    private fun extractAllowedTargets(ann: Annotation): List<String> {
        val elem = ann.elements().firstOrNull { it.name().equalsString("allowedTargets") } ?: return emptyList()
        val arr = elem.value() as? AnnotationValue.OfArray ?: return emptyList()
        return arr.values().mapNotNull { value ->
            val cls = (value as? AnnotationValue.OfClass)?.classSymbol()?.descriptorString() ?: return@mapNotNull null
            descriptorToInternalName(cls)
        }
    }

    private fun extractEffectArray(
        ann: Annotation,
        key: String,
    ): Set<JvmEffect>? {
        val values = extractStringArray(ann, key)
        if (values.isEmpty()) {
            return null
        }
        return values
            .map { name ->
            JvmEffect.entries.firstOrNull { it.name == name }
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unknown JvmEffect '$name' inside @SbobScope",
                )
        }.toSet()
    }

    private fun extractStringElement(
        ann: Annotation,
        key: String,
    ): String? {
        val elem = ann.elements().firstOrNull { it.name().equalsString(key) } ?: return null
        return (elem.value() as? AnnotationValue.OfString)?.stringValue()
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

    private fun descriptorToInternalName(desc: String): String =
        if (desc.startsWith('L') && desc.endsWith(';')) {
            desc.substring(1, desc.length - 1)
        } else {
            desc
        }

    fun buildSyntheticReflectionMap(
        aotGraph: ExtractedAotGraph,
        waivers: SbobWaivers,
    ): Map<MethodSignature, List<String>> {
        val combined = linkedMapOf<MethodSignature, MutableList<String>>()
        for ((sig, targets) in aotGraph.reflectiveCallerBindings) {
            combined.computeIfAbsent(sig) { mutableListOf() }.addAll(targets)
        }
        for (waiver in waivers.waivers) {
            if (waiver.escapeKind == io.mazewall.sbob.schema.EscapeKind.DYNAMIC_CLASS_FOR_NAME &&
                waiver.allowedTargets.isNotEmpty()
            ) {
                val callerSig =
                    runCatching { MethodSignature.parse(waiver.caller) }.getOrNull()
                        ?: throw SbobFailureException(
                            ExitCode.ERR_INVALID_CONFIGURATION,
                            "Waiver '${waiver.id}' has malformed caller signature '${waiver.caller}'",
                        )
                combined.computeIfAbsent(callerSig) { mutableListOf() }.addAll(waiver.allowedTargets)
            }
        }
        return combined
    }

    fun collectPhaseARoots(
        aotGraph: ExtractedAotGraph,
        logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        hierarchy: HierarchyIndex,
    ): Set<MethodSignature> {
        val roots = sortedSetOf<MethodSignature>()
        val seedClasses = aotGraph.phaseARootClasses + logging.referencedClassesInternal
        for (cls in seedClasses) {
            roots.addAll(hierarchy.methodSignaturesForClass(cls))
        }
        roots.addAll(aotGraph.phaseBRootMethods)
        return roots
    }

    fun collectPhaseBRoots(
        aotGraph: ExtractedAotGraph,
        reachableClasses: Set<String>,
        hierarchy: HierarchyIndex,
    ): Set<MethodSignature> {
        val roots = sortedSetOf<MethodSignature>()
        roots.addAll(aotGraph.phaseBRootMethods)
        val nettyWorkers = listOf(
            "io/netty/channel/SingleThreadIoEventLoop",
            "io/netty/channel/nio/NioIoHandler",
            "io/netty/channel/epoll/EpollIoHandler",
            "io/netty/channel/uring/IoUringIoHandler",
            "io/netty/channel/epoll/EpollEventLoop",
            "io/netty/channel/nio/NioEventLoop",
        )
        for (worker in nettyWorkers) {
            if (worker in reachableClasses) {
                roots.addAll(hierarchy.methodSignaturesForClass(worker))
            }
        }
        return roots
    }

    private class ScanState {
        val phaseBMethods = sortedSetOf<MethodSignature>()
        val phaseBClasses = sortedSetOf<String>()
        val reflectiveBindings = linkedMapOf<MethodSignature, List<String>>()
        val scopedCandidates = mutableListOf<ScopedCandidate>()
        val endpoints = mutableListOf<DiscoveredEndpoint>()
    }
}
