package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.DiscoveredHttpEndpoint
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.ReflectiveLookupWrapper
import dev.mazewall.sbob.core.ScopedEntrypointCandidate
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobWaivers
import dev.mazewall.sbob.schema.TriggerType
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationValue
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.MethodModel
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Framework-neutral extractor reading only `META-INF/services`, universal `:sbob:annotations`
 * (`@SbobScope`, `@SbobReflectiveCaller`), and merging optional [FrameworkContribution] metadata.
 */
internal object UniversalEntrypointExtractor {
    private const val DESC_SBOB_REFLECTIVE = "Ldev/mazewall/sbob/annotations/SbobReflectiveCaller;"
    private const val DESC_SBOB_SCOPE = "Ldev/mazewall/sbob/annotations/SbobScope;"
    private const val SERVICES_PREFIX = "META-INF/services/"

    data class ExtractedApplicationGraph(
        val entryClassInternal: String,
        val launcherMainClass: String?,
        val phaseARootClasses: Set<String>,
        val phaseAInstantiatedClasses: Set<String>,
        val explicitSteadyStateRootMethods: Set<MethodSignature>?,
        val universalScopedMethods: Set<MethodSignature>,
        val reflectiveCallerBindings: Map<MethodSignature, List<String>>,
        val scopedCandidates: List<ScopedEntrypointCandidate>,
        val httpEndpoints: List<DiscoveredHttpEndpoint>,
        val serviceProviderClasses: Set<String>,
        val scheduledMethods: Set<MethodSignature>,
        val additionalEffects: Set<JvmEffect>,
        val synthesizedAnnotationInterfaces: Set<String>,
        val isolatedBuildToolClassPrefixes: Set<String>,
        val exemptReflectiveBootstrapOwners: Set<String>,
        val reflectiveLookupWrappers: List<ReflectiveLookupWrapper>,
        val syntheticGlueClasses: Set<String>,
    ) {
        val phaseBRootMethods: Set<MethodSignature>
            get() =
                explicitSteadyStateRootMethods?.let { (it + universalScopedMethods).toSortedSet() }
                    ?: universalScopedMethods
    }

    fun extract(
        universe: ClasspathUniverse,
        contribution: FrameworkContribution,
    ): ExtractedApplicationGraph {
        val phaseAClasses = sortedSetOf(contribution.entryClassInternal)
        phaseAClasses.addAll(contribution.phaseARootClasses)

        val serviceProviders = sortedSetOf<String>()
        collectServiceProviders(universe, serviceProviders)
        phaseAClasses.addAll(serviceProviders)

        val state = ScanState()
        val cf = ClassFile.of()
        for (className in universe.appClassNames) {
            val bytes = universe.findClassBytes(className) ?: continue
            val model =
                try {
                    cf.parse(bytes)
                } catch (ex: IllegalArgumentException) {
                    throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Corrupt classfile '$className': ${ex.message.orEmpty()}", cause = ex)
                }
            for (method in model.methods()) {
                val sig = MethodSignature(className, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString())
                inspectMethodAnnotations(sig, readAnnotations(method), state)
            }
        }
        phaseAClasses.addAll(state.scopedOwnerClasses)

        val mergedScoped = mergeScopedCandidates(contribution.scopedCandidates, state.scopedCandidates)
        return ExtractedApplicationGraph(
            entryClassInternal = contribution.entryClassInternal,
            launcherMainClass = contribution.launcherMainClass,
            phaseARootClasses = phaseAClasses,
            phaseAInstantiatedClasses = (contribution.phaseAInstantiatedClasses + state.scopedOwnerClasses).toSortedSet(),
            explicitSteadyStateRootMethods = contribution.steadyStateRootMethods?.toSortedSet(),
            universalScopedMethods = state.universalScopedMethods,
            reflectiveCallerBindings = state.reflectiveBindings,
            scopedCandidates = mergedScoped,
            httpEndpoints = contribution.discoveredEndpoints,
            serviceProviderClasses = serviceProviders,
            scheduledMethods = contribution.scheduledMethods.toSortedSet(),
            additionalEffects = contribution.additionalEffects.toSet(),
            synthesizedAnnotationInterfaces = contribution.synthesizedAnnotationInterfaces.toSet(),
            isolatedBuildToolClassPrefixes = contribution.isolatedBuildToolClassPrefixes.toSet(),
            exemptReflectiveBootstrapOwners = contribution.exemptReflectiveBootstrapOwners.toSet(),
            reflectiveLookupWrappers = contribution.reflectiveLookupWrappers,
            syntheticGlueClasses = contribution.syntheticGlueClasses.toSet(),
        )
    }

    fun buildSyntheticReflectionMap(
        appGraph: ExtractedApplicationGraph,
        waivers: SbobWaivers,
    ): Map<MethodSignature, List<String>> {
        val combined = linkedMapOf<MethodSignature, MutableList<String>>()
        for ((sig, targets) in appGraph.reflectiveCallerBindings) {
            combined.computeIfAbsent(sig) { mutableListOf() }.addAll(targets)
        }
        for (waiver in waivers.waivers) {
            if (waiver.escapeKind == EscapeKind.DYNAMIC_CLASS_FOR_NAME && waiver.allowedTargets.isNotEmpty()) {
                val callerSig =
                    MethodSignature.parseOrNull(waiver.caller)
                        ?: throw SbobFailureException(
                            ExitCode.ERR_INVALID_CONFIGURATION,
                            "Waiver '${waiver.id}' has malformed caller signature '${waiver.caller}'",
                        )
                val normalized = waiver.allowedTargets.map { it.trim().replace('.', '/') }
                combined.computeIfAbsent(callerSig) { mutableListOf() }.addAll(normalized)
            }
        }
        return combined
    }

    fun collectPhaseARoots(
        appGraph: ExtractedApplicationGraph,
        logging: LoggingConfigAnalyzer.LoggingAnalysisResult,
        hierarchy: HierarchyIndex,
    ): Set<MethodSignature> {
        val roots = sortedSetOf<MethodSignature>()
        val seedClasses = appGraph.phaseARootClasses + logging.referencedClassesInternal
        for (cls in seedClasses) {
            roots.addAll(hierarchy.methodSignaturesForClass(cls))
        }
        appGraph.explicitSteadyStateRootMethods?.let(roots::addAll)
        roots.addAll(appGraph.universalScopedMethods)
        return roots
    }

    fun collectPhaseBRoots(
        appGraph: ExtractedApplicationGraph,
        phaseARoots: Set<MethodSignature>,
    ): Set<MethodSignature> =
        if (appGraph.explicitSteadyStateRootMethods != null) {
            appGraph.phaseBRootMethods
        } else {
            (phaseARoots + appGraph.universalScopedMethods).toSortedSet()
        }

    private fun collectServiceProviders(
        universe: ClasspathUniverse,
        target: MutableSet<String>,
    ) {
        for (path in universe.listResources(SERVICES_PREFIX)) {
            for (raw in universe.readAllResources(path)) {
                val text = String(raw, StandardCharsets.UTF_8)
                for (rawLine in text.lineSequence()) {
                    val clean = rawLine.substringBefore('#').trim()
                    if (isValidBinaryClassName(clean)) {
                        target.add(clean.replace('.', '/'))
                    }
                }
            }
        }
    }

    private fun isValidBinaryClassName(name: String): Boolean {
        if (name.isEmpty()) return false
        val segments = name.split('.')
        return segments.all { seg ->
            seg.isNotEmpty() &&
                Character.isJavaIdentifierStart(seg[0]) &&
                seg.substring(1).all(Character::isJavaIdentifierPart)
        }
    }

    private fun inspectMethodAnnotations(
        sig: MethodSignature,
        anns: List<Annotation>,
        state: ScanState,
    ) {
        for (ann in anns) {
            when (ann.classSymbol().descriptorString()) {
                DESC_SBOB_REFLECTIVE -> state.reflectiveBindings[sig] = extractAllowedTargets(ann)
                DESC_SBOB_SCOPE -> {
                    val customId = extractStringElement(ann, "id")?.trim()?.takeIf { it.isNotEmpty() } ?: sig.toString()
                    val effects = extractEffectArray(ann, "allowedEffects")
                    state.scopedOwnerClasses.add(sig.owner)
                    state.universalScopedMethods.add(sig)
                    state.scopedCandidates.add(
                        ScopedEntrypointCandidate(customId, sig, TriggerType.SBOB_SCOPE, effects),
                    )
                }
            }
        }
    }

    private fun mergeScopedCandidates(
        frameworkCandidates: List<ScopedEntrypointCandidate>,
        universalCandidates: List<ScopedEntrypointCandidate>,
    ): List<ScopedEntrypointCandidate> {
        val byMethodAndKind = LinkedHashMap<String, ScopedEntrypointCandidate>()
        for (candidate in universalCandidates) {
            byMethodAndKind["${candidate.triggerType}:${candidate.method}"] = candidate
        }
        for (candidate in frameworkCandidates) {
            byMethodAndKind.putIfAbsent("${candidate.triggerType}:${candidate.method}", candidate)
        }
        return byMethodAndKind.values.sortedWith(
            compareBy({ it.triggerType.name }, { it.id }, { it.method.toString() }),
        )
    }

    private fun extractAllowedTargets(ann: Annotation): List<String> {
        val elem = ann.elements().firstOrNull { it.name().equalsString("allowedTargets") } ?: return emptyList()
        val arr = elem.value() as? AnnotationValue.OfArray ?: return emptyList()
        return arr.values().mapNotNull { value ->
            val cls = (value as? AnnotationValue.OfClass)?.classSymbol()?.descriptorString() ?: return@mapNotNull null
            if (cls.startsWith('L') && cls.endsWith(';')) cls.substring(1, cls.length - 1) else cls
        }
    }

    private fun extractEffectArray(
        ann: Annotation,
        key: String,
    ): Set<JvmEffect>? {
        val arr = ann.elements().firstOrNull { it.name().equalsString(key) }?.value() as? AnnotationValue.OfArray
        val values = arr?.values()?.mapNotNull { (it as? AnnotationValue.OfString)?.stringValue() }.orEmpty()
        return values.takeIf { it.isNotEmpty() }?.mapTo(linkedSetOf()) { name ->
            JvmEffect.entries.firstOrNull { it.name == name }
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unknown JvmEffect '$name' inside @SbobScope",
                )
        }
    }

    private fun extractStringElement(
        ann: Annotation,
        key: String,
    ): String? {
        val elem = ann.elements().firstOrNull { it.name().equalsString(key) } ?: return null
        return (elem.value() as? AnnotationValue.OfString)?.stringValue()
    }

    private fun readAnnotations(method: MethodModel): List<Annotation> {
        val vis = method.findAttribute(Attributes.runtimeVisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        val invis = method.findAttribute(Attributes.runtimeInvisibleAnnotations()).map { it.annotations() }.orElse(emptyList())
        return vis + invis
    }

    private class ScanState {
        val scopedOwnerClasses = sortedSetOf<String>()
        val universalScopedMethods = sortedSetOf<MethodSignature>()
        val reflectiveBindings = linkedMapOf<MethodSignature, List<String>>()
        val scopedCandidates = mutableListOf<ScopedEntrypointCandidate>()
    }
}
