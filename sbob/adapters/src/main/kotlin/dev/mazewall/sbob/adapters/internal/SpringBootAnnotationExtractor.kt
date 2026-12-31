package dev.mazewall.sbob.adapters.internal

import dev.mazewall.sbob.core.DiscoveredHttpEndpoint
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.ScopedEntrypointCandidate
import dev.mazewall.sbob.schema.SbobPatternRenderer
import dev.mazewall.sbob.schema.TriggerType
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationValue
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Extracts Spring Boot Phase B handler, listener, filter, router, actuator, GraphQL, messaging,
 * async, and scheduled roots plus structural Spring AOT generated-class matching.
 */
public object SpringBootAnnotationExtractor {
    public class ScanState {
        public val phaseBMethods: java.util.SortedSet<MethodSignature> = sortedSetOf()
        public val scopedCandidates: MutableList<ScopedEntrypointCandidate> = mutableListOf()
        public val endpoints: MutableList<DiscoveredHttpEndpoint> = mutableListOf()
        public val scheduledMethods: java.util.SortedSet<MethodSignature> = sortedSetOf()
    }

    private const val DESC_SPRING_AI_TOOL = "Lorg/springframework/ai/tool/annotation/Tool;"
    private const val DESC_SCHEDULED = "Lorg/springframework/scheduling/annotation/Scheduled;"
    private const val DESC_ASYNC = "Lorg/springframework/scheduling/annotation/Async;"
    private const val AOT_INITIALIZER_SUFFIX = "__ApplicationContextInitializer"

    private val standardHttpMethods = listOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")

    private val cglibProxyRegex =
        Regex(""".+\$\$(?:SpringCGLIB\$\$(?:FastClass\$\$)?[0-9]+|FastClassBySpringCGLIB\$\$[0-9a-fA-F]+)$""")
    private val aotAccessorRegex =
        Regex(""".+__(?:Accessor|Instantiator)_[A-Za-z0-9]+(?:\$[A-Za-z0-9_]+)?$""")
    private val aotExactSuffixes =
        listOf(
            "__BeanDefinitions",
            "__Autowiring",
            "__BeanFactoryRegistrations",
            AOT_INITIALIZER_SUFFIX,
        )
    private val aotCompanionSuffixes =
        listOf(
            "__BeanDefinitions",
            "__BeanFactoryRegistrations",
            "__Autowiring",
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

    private val repeatableContainerDescriptors =
        setOf(
            "Lorg/springframework/scheduling/annotation/Schedules;",
            "Lorg/springframework/kafka/annotation/KafkaListeners;",
            "Lorg/springframework/amqp/rabbit/annotation/RabbitListeners;",
            "Lorg/springframework/jms/annotation/JmsListeners;",
        )

    private val phaseBOnlyAnnotations =
        setOf(
            "Lorg/springframework/context/event/EventListener;",
            "Lorg/springframework/transaction/event/TransactionalEventListener;",
            "Lorg/springframework/graphql/data/method/annotation/QueryMapping;",
            "Lorg/springframework/graphql/data/method/annotation/MutationMapping;",
            "Lorg/springframework/graphql/data/method/annotation/SubscriptionMapping;",
            "Lorg/springframework/messaging/handler/annotation/MessageMapping;",
            "Lorg/springframework/boot/actuate/endpoint/annotation/ReadOperation;",
            "Lorg/springframework/boot/actuate/endpoint/annotation/WriteOperation;",
            "Lorg/springframework/boot/actuate/endpoint/annotation/DeleteOperation;",
            DESC_ASYNC,
        )

    private val filterAndRouterMethodsBySupertype =
        mapOf(
            "jakarta/servlet/Filter" to setOf("doFilter"),
            "javax/servlet/Filter" to setOf("doFilter"),
            "org/springframework/web/filter/OncePerRequestFilter" to setOf("doFilterInternal", "doFilter"),
            "org/springframework/web/server/WebFilter" to setOf("filter"),
            "org/springframework/web/reactive/function/server/RouterFunction" to setOf("route"),
            "org/springframework/web/servlet/function/RouterFunction" to setOf("route"),
        )

    private val routerFunctionReturnDescriptors =
        setOf(
            "Lorg/springframework/web/reactive/function/server/RouterFunction;",
            "Lorg/springframework/web/servlet/function/RouterFunction;",
        )

    public fun scanAll(models: Map<String, ClassModel>): ScanState {
        val state = ScanState()
        for ((className, model) in models) {
            scanClass(model, className, models, state)
        }
        return state
    }

    public fun isSpringAotGeneratedClassName(internalName: String): Boolean {
        val simpleName = internalName.substringAfterLast('/')
        if (cglibProxyRegex.matches(simpleName) || aotAccessorRegex.matches(simpleName)) {
            return true
        }
        val base = simpleName.substringBefore('$')
        return aotExactSuffixes.any { suffix -> base.length > suffix.length && base.endsWith(suffix) }
    }

    public fun isSpringAotCompanionClassName(internalName: String): Boolean {
        val base = internalName.substringAfterLast('/').substringBefore('$')
        return aotCompanionSuffixes.any { suffix -> base.length > suffix.length && base.endsWith(suffix) }
    }

    private fun scanClass(
        model: ClassModel,
        className: String,
        models: Map<String, ClassModel>,
        state: ScanState,
    ) {
        val classAnns = readAnnotations(model)
        val classPrefixPaths = extractMappingPaths(classAnns)
        val classAsync = classAnns.any { it.classSymbol().descriptorString() == DESC_ASYNC }
        val inheritedHandlerMethods = collectInheritedHandlerMethodNames(model, models)
        for (method in model.methods()) {
            val methodName = method.methodName().stringValue()
            val returnDesc = method.methodTypeSymbol().returnType().descriptorString()
            val sig = MethodSignature(className, methodName, method.methodTypeSymbol().descriptorString())
            val unwrapped = unwrapRepeatableAnnotations(readAnnotations(method))
            inspectMethodAnnotations(sig, unwrapped, classPrefixPaths, state)
            if (isImplicitPhaseBMethod(method, methodName, returnDesc, classAsync, inheritedHandlerMethods)) {
                state.phaseBMethods.add(sig)
            }
        }
    }

    private fun isImplicitPhaseBMethod(
        method: MethodModel,
        methodName: String,
        returnDesc: String,
        classAsync: Boolean,
        inheritedHandlerMethods: Set<String>,
    ): Boolean {
        if (methodName == "<init>" || methodName == "<clinit>") {
            return false
        }
        val flags = method.flags().flagsMask()
        val isSynthetic = (flags and ClassFile.ACC_SYNTHETIC) != 0
        val isPublic = (flags and ClassFile.ACC_PUBLIC) != 0
        val isStatic = (flags and ClassFile.ACC_STATIC) != 0
        return when {
            isSynthetic -> false
            methodName in inheritedHandlerMethods -> true
            returnDesc in routerFunctionReturnDescriptors -> true
            else -> classAsync && isPublic && !isStatic
        }
    }

    private fun collectInheritedHandlerMethodNames(
        root: ClassModel,
        models: Map<String, ClassModel>,
    ): Set<String> {
        val result = linkedSetOf<String>()
        val visited = hashSetOf<String>()
        val queue = ArrayDeque<ClassModel>()
        queue.add(root)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            for (superName in directSupertypes(current)) {
                filterAndRouterMethodsBySupertype[superName]?.let(result::addAll)
                if (visited.add(superName)) {
                    models[superName]?.let(queue::add)
                }
            }
        }
        return result
    }

    private fun directSupertypes(model: ClassModel): List<String> {
        val out = mutableListOf<String>()
        model.superclass().ifPresent { out.add(it.asInternalName()) }
        model.interfaces().forEach { out.add(it.asInternalName()) }
        return out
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
                desc in phaseBOnlyAnnotations -> state.phaseBMethods.add(sig)
            }
        }
    }

    private fun unwrapRepeatableAnnotations(anns: List<Annotation>): List<Annotation> {
        val out = ArrayList<Annotation>(anns.size)
        for (ann in anns) {
            if (ann.classSymbol().descriptorString() in repeatableContainerDescriptors) {
                val elem = ann.elements().firstOrNull { it.name().equalsString("value") }
                val arr = elem?.value() as? AnnotationValue.OfArray
                arr?.values()?.forEach { value ->
                    (value as? AnnotationValue.OfAnnotation)?.annotation()?.let(out::add)
                }
            } else {
                out.add(ann)
            }
        }
        return out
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
                val normalized = normalizeEndpointPath(prefix, suffix)
                val pattern = SbobPatternRenderer.formatHttpEndpoint(0, normalized)
                state.endpoints.add(DiscoveredHttpEndpoint(pattern, httpMethods, sig))
            }
        }
        state.scopedCandidates.add(ScopedEntrypointCandidate(sig.toString(), sig, TriggerType.WEB_ENDPOINT, null))
    }

    private fun normalizeEndpointPath(
        prefix: String,
        suffix: String,
    ): String {
        val combined = "${prefix.trimEnd('/')}/${suffix.trimStart('/')}".trimEnd('/')
        return when {
            combined.isEmpty() -> "/"
            combined.startsWith('/') -> combined
            else -> "/$combined"
        }
    }

    private fun resolveHttpMethods(
        ann: Annotation,
        annDesc: String,
    ): List<String> {
        val fixed = requestMappingHttpMethods[annDesc].orEmpty()
        if (fixed.isNotEmpty()) {
            return fixed
        }
        return extractEnumArray(ann, "method").ifEmpty { standardHttpMethods }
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
}
