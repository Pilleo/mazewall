package io.mazewall.sbob.graalvm

import com.oracle.graal.pointsto.meta.AnalysisMethod
import com.oracle.graal.pointsto.meta.AnalysisType
import com.oracle.graal.pointsto.meta.AnalysisUniverse
import io.mazewall.sbob.core.CallGraphView
import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobPatternRenderer
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.SbobWaivers
import io.mazewall.sbob.schema.Sha256
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.nio.charset.StandardCharsets
import java.util.IdentityHashMap

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Method-level input record for constructing a [PointsToGraphSnapshot] outside or inside
 * a hosted GraalVM `native-image` `Feature.afterAnalysis` callback.
 */
public data class PointsToMethodNode(
    public val signature: MethodSignature,
    public val callers: Set<MethodSignature> = emptySet(),
    public val isNative: Boolean = false,
    public val isReachable: Boolean = true,
    public val directCalleeEffects: Set<JvmEffect> = emptySet(),
)

/**
 * Serializable/test-friendly representation of GraalVM SubstrateVM's points-to analysis universe.
 */
public data class PointsToUniverseData(
    public val instantiatedTypes: Set<String>,
    public val reachableClasses: Set<String>,
    public val invokedMethods: List<PointsToMethodNode>,
    public val steadyStateEntrypoints: Set<MethodSignature> = emptySet(),
    public val dynamicProxyTuples: Set<List<String>> = emptySet(),
    public val lambdaHostClasses: Set<String> = emptySet(),
)

/**
 * Points-to precision snapshot adapting GraalVM SubstrateVM `AnalysisUniverse` onto `:sbob:core`'s
 * shared [CallGraphView] interface for Path B generation and RTA benchmarking.
 */
public class PointsToGraphSnapshot(
    override val reachableClasses: Set<String>,
    override val phaseAMethods: Set<MethodSignature>,
    override val phaseBMethods: Set<MethodSignature>,
    override val callEdges: Map<MethodSignature, Set<MethodSignature>>,
    override val instantiatedTypes: Set<String>,
    override val dynamicProxyTuples: Set<List<String>>,
    override val lambdaHostClasses: Set<String>,
    override val phase0PreInitClasses: Set<String>,
    private val methodEffectsMap: Map<MethodSignature, Set<JvmEffect>>,
    private val witnessParents: Map<MethodSignature, MethodSignature?>,
) : CallGraphView {
    private class State(
        val snapshot: PointsToGraphSnapshot,
        val appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
    )

    private constructor(state: State) : this(
        reachableClasses = state.snapshot.reachableClasses,
        phaseAMethods = state.snapshot.phaseAMethods,
        phaseBMethods = state.snapshot.phaseBMethods,
        callEdges = state.snapshot.callEdges,
        instantiatedTypes = state.snapshot.instantiatedTypes,
        dynamicProxyTuples = state.snapshot.dynamicProxyTuples,
        lambdaHostClasses = state.snapshot.lambdaHostClasses,
        phase0PreInitClasses = state.snapshot.phase0PreInitClasses,
        methodEffectsMap = state.snapshot.methodEffectsMap,
        witnessParents = state.snapshot.witnessParents,
    ) {
        appliedWaivers = state.appliedWaivers
    }

    internal var appliedWaivers: List<SbobJvmProfile.AppliedWaiver> = emptyList()
        private set

    internal companion object {
        internal fun createWithWaivers(
            snapshot: PointsToGraphSnapshot,
            appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
        ): PointsToGraphSnapshot = PointsToGraphSnapshot(State(snapshot, appliedWaivers))
    }

    /** Direct OS-facing [JvmEffect]s triggered by calling [method]. */
    public override fun methodEffects(method: MethodSignature): Set<JvmEffect> = methodEffectsMap[method].orEmpty()

    /** Shortest deterministic BFS call-chain witness to [targetMethod]. */
    public override fun witnessPath(targetMethod: MethodSignature): List<String> {
        val chain = mutableListOf<String>()
        var current: MethodSignature? = targetMethod
        val seen = HashSet<MethodSignature>()
        while (current != null && seen.add(current)) {
            chain.add(current.toString())
            current = witnessParents[current]
        }
        return chain.asReversed()
    }

    /** Union of all [JvmEffect]s across every invoked method in [phaseAMethods]. */
    public val processEffects: Set<JvmEffect>
        get() = phaseAMethods.flatMapTo(sortedSetOf()) { methodEffects(it) }

    /** Union of all [JvmEffect]s across [phaseBMethods] (or process effects when no Phase B roots exist). */
    public val steadyStateEffects: Set<JvmEffect>
        get() =
            if (phaseBMethods.isEmpty()) {
                processEffects
            } else {
                phaseBMethods.flatMapTo(sortedSetOf()) { methodEffects(it) }
            }
}

/**
 * Extracts [PointsToGraphSnapshot] and native [GeneratorResult] artifacts from GraalVM 25
 * `AnalysisUniverse` (`Feature.afterAnalysis`) or explicit [PointsToUniverseData].
 */
public object PointsToUniverseExtractor {
    private val primitiveDescriptors = setOf("B", "C", "D", "F", "I", "J", "S", "Z", "V")

    /** Extracts a [PointsToGraphSnapshot] directly from a live SubstrateVM [AnalysisUniverse]. */
    public fun fromAnalysisUniverse(
        universe: AnalysisUniverse,
        classpathUniverse: ClasspathUniverse? = null,
        waivers: SbobWaivers = SbobWaivers(),
    ): PointsToGraphSnapshot =
        fromUniverseData(
            data = convertAnalysisUniverse(universe),
            classpathUniverse = classpathUniverse,
            waivers = waivers,
        )

    /** Resolves effects, call edges, and witness parents from [data] under fail-closed checks. */
    public fun fromUniverseData(
        data: PointsToUniverseData,
        classpathUniverse: ClasspathUniverse? = null,
        waivers: SbobWaivers = SbobWaivers(),
    ): PointsToGraphSnapshot {
        val _ = GraalBytecodeSinkLookup.validateWaiverDates(waivers, referenceDate = null)
        val cache = HashMap<String, ClassModel>()
        val waiverRecorder = GraalBytecodeSinkLookup.AppliedWaiverRecorder()
        val phaseA = data.invokedMethods
            .filter { it.isReachable }
            .map { it.signature }
            .toSortedSet()
        val callEdges = linkedMapOf<MethodSignature, MutableSet<MethodSignature>>()
        val methodEffects = linkedMapOf<MethodSignature, MutableSet<JvmEffect>>()
        val roots = HashSet<MethodSignature>()

        for (node in data.invokedMethods) {
            if (!node.isReachable) {
                continue
            }
            if (node.callers.isEmpty()) {
                roots.add(node.signature)
            }
            for (caller in node.callers) {
                callEdges.computeIfAbsent(caller) { sortedSetOf() }.add(node.signature)
            }
            val bytecodeFx =
                GraalBytecodeSinkLookup.inspectInvokedMethod(
                    sig = node.signature,
                    isNative = node.isNative,
                    classModelCache = cache,
                    universe = classpathUniverse,
                    waivers = waivers,
                    waiverRecorder = waiverRecorder,
                )
            val combined = (bytecodeFx + node.directCalleeEffects).toSortedSet()
            if (combined.isNotEmpty()) {
                methodEffects.computeIfAbsent(node.signature) { sortedSetOf() }.addAll(combined)
            }
        }

        val phaseB = computeReachableFrom(data.steadyStateEntrypoints, callEdges)
        val witnessParents = computeWitnessParents(roots, callEdges)
        val preInit = collectPhase0PreInitClasses(data.reachableClasses, waiverRecorder.matchedJniWaivers)

        val baseSnapshot =
            PointsToGraphSnapshot(
                reachableClasses = data.reachableClasses.toSortedSet(),
                phaseAMethods = phaseA,
                phaseBMethods = phaseB,
                callEdges = callEdges.mapValues { it.value.toSet() },
                instantiatedTypes = data.instantiatedTypes.toSortedSet(),
                dynamicProxyTuples = data.dynamicProxyTuples,
                lambdaHostClasses = data.lambdaHostClasses.toSortedSet(),
                phase0PreInitClasses = preInit,
                methodEffectsMap = methodEffects.mapValues { it.value.toSet() },
                witnessParents = witnessParents,
            )
        return PointsToGraphSnapshot.createWithWaivers(baseSnapshot, waiverRecorder.toAppliedWaivers())
    }

    /** Generates SBoB `0.4.0` companion profiles and manifests for a native [snapshot]. */
    public fun generateResult(
        classpathUniverse: ClasspathUniverse,
        snapshot: PointsToGraphSnapshot,
        options: GeneratorOptions = GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY),
        jdkVersion: String = Runtime.version().feature().toString(),
    ): GeneratorResult {
        val evalDate = GraalBytecodeSinkLookup.validateWaiverDates(options.waivers, options.referenceDateUtc)
        val nativeOptions = options.copy(packagingLayout = PackagingLayout.NATIVE_BINARY)
        val startClass =
            classpathUniverse.mainAttributes["Start-Class"]?.replace('.', '/')
                ?: classpathUniverse.appClassNames.firstOrNull { it.endsWith("Application") }
                ?: "com/acme/NativeApplication"
        val aotInit = "${startClass}__ApplicationContextInitializer"
        val bootVersion = classpathUniverse.mainAttributes["Spring-Boot-Version"] ?: "4.2.0"

        val processEffects = snapshot.processEffects
        val steadyEffects = snapshot.steadyStateEffects
        val classesAllow = formatSortedLines(snapshot.reachableClasses)
        val proxiesAllow = if (snapshot.dynamicProxyTuples.isEmpty()) {
            ""
        } else {
            snapshot.dynamicProxyTuples
            .map { it.joinToString(",") }
            .sorted()
            .joinToString("\n", postfix = "\n")
        }
        val loaderSha = ""

        val classesBytes = classesAllow.toByteArray(StandardCharsets.UTF_8)
        val proxiesBytes = proxiesAllow.toByteArray(StandardCharsets.UTF_8)
        val loaderBytes = loaderSha.toByteArray(StandardCharsets.UTF_8)

        val appliedWaivers = snapshot.appliedWaivers
        val refDateOut = if (appliedWaivers.isNotEmpty() || nativeOptions.referenceDateUtc != null) evalDate.toString() else null

        val context =
            NativeProfileContext(
                classpathUniverse = classpathUniverse,
                options = nativeOptions,
                snapshot = snapshot,
                processEffects = processEffects,
                steadyEffects = steadyEffects,
                startClass = startClass,
                aotInit = aotInit,
                bootVersion = bootVersion,
                jdkVersion = jdkVersion,
                allowSha = Sha256.hex(classesBytes),
                proxySha = Sha256.hex(proxiesBytes),
                loaderSha = Sha256.hex(loaderBytes),
                appliedWaivers = appliedWaivers,
                referenceDateUtc = refDateOut,
            )
        val jvmProfile = buildNativeJvmProfile(context)
        val jvmBytes = jvmProfile.toYaml().toByteArray(StandardCharsets.UTF_8)
        val baseProfile =
            buildNativeBaseProfile(
                classpathUniverse = classpathUniverse,
                options = nativeOptions,
                processEffects = processEffects,
                waiverCount = appliedWaivers.size,
                jvmProfileSha256 = Sha256.hex(jvmBytes),
            )
        val baseBytes = RuntimeProfileCodec.toYaml(baseProfile).toByteArray(StandardCharsets.UTF_8)

        val seal =
            SbobSealManifest(
                subject = SbobSealManifest.Subject(classpathUniverse.jarName, classpathUniverse.canonicalContentSha256),
                artifacts =
                    listOf(
                        artifact(SbobSealManifest.PATH_BASE_YAML, baseBytes),
                        artifact(SbobSealManifest.PATH_JVM_YAML, jvmBytes),
                        artifact(SbobSealManifest.PATH_CLASSES_ALLOW, classesBytes),
                        artifact(SbobSealManifest.PATH_PROXIES_ALLOW, proxiesBytes),
                        artifact(SbobSealManifest.PATH_LOADER_SHA256, loaderBytes),
                    ),
            )
        return GeneratorResult(
            baseProfile = baseProfile,
            jvmProfile = jvmProfile,
            classesAllow = classesAllow,
            proxiesAllow = proxiesAllow,
            loaderSha256 = loaderSha,
            sealManifest = seal,
            canonicalContentSha256 = classpathUniverse.canonicalContentSha256,
            unsealedArchiveSha256 = classpathUniverse.unsealedArchiveSha256,
            callGraph = snapshot,
            processEffects = processEffects,
            steadyStateEffects = steadyEffects,
        )
    }

    private data class NativeProfileContext(
        val classpathUniverse: ClasspathUniverse,
        val options: GeneratorOptions,
        val snapshot: PointsToGraphSnapshot,
        val processEffects: Set<JvmEffect>,
        val steadyEffects: Set<JvmEffect>,
        val startClass: String,
        val aotInit: String,
        val bootVersion: String,
        val jdkVersion: String,
        val allowSha: String,
        val proxySha: String,
        val loaderSha: String,
        val appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
        val referenceDateUtc: String?,
    )

    private fun buildNativeJvmProfile(ctx: NativeProfileContext): SbobJvmProfile {
        val drops = ctx.processEffects.filter { it !in ctx.steadyEffects }.sortedBy { it.ordinal }
        val absent = JvmEffect.entries.filter { it !in ctx.processEffects }
        return SbobJvmProfile(
            runtimeKind = RuntimeKind.GRAALVM_NATIVE,
            subject =
                SbobJvmProfile.Subject(
                    jarName = ctx.classpathUniverse.jarName,
                    nativeBinaryPath = ctx.options.nativeBinaryPath ?: "/app/${ctx.classpathUniverse.jarName}",
                    unsealedArchiveSha256 = ctx.classpathUniverse.unsealedArchiveSha256,
                    canonicalContentSha256 = ctx.classpathUniverse.canonicalContentSha256,
                    springBootVersion = ctx.bootVersion,
                    startClass = ctx.startClass,
                    aotInitializer = ctx.aotInit,
                    analysisJdk =
                        SbobJvmProfile.AnalysisJdk(
                            ctx.jdkVersion,
                            "linux",
                            ctx.options.architectures.firstOrNull() ?: "amd64",
                        ),
                ),
            runtimeInvariants =
                SbobJvmProfile.RuntimeInvariants(
                    allowedPackagingLayouts = listOf(PackagingLayout.NATIVE_BINARY),
                    landlockTsyncPolicy = ctx.options.landlockTsyncPolicy,
                    profilePolicy = ctx.options.profilePolicy,
                    compiledActiveProfiles = ctx.options.compiledActiveProfiles.sorted(),
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = ctx.loaderSha,
                    allowlistSha256 = ctx.allowSha,
                    proxyAllowlistSha256 = ctx.proxySha,
                    phase0PreInitClasses = ctx.snapshot.phase0PreInitClasses.sorted(),
                    hiddenClassLambdaHosts = ctx.snapshot.lambdaHostClasses.sorted(),
                    allowedJdkHiddenClassCallers = emptyList(),
                ),
            jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
            nativeLibraries = SbobJvmProfile.NativeLibraries(startupScratchUnpack = false, bundledLoadAllowed = emptyList()),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = ctx.processEffects.sortedBy { it.ordinal },
                    absentAndDenied = absent,
                    steadyStatePostStartupDrop = drops,
                ),
            audit = SbobJvmProfile.Audit(appliedWaivers = ctx.appliedWaivers, referenceDateUtc = ctx.referenceDateUtc),
        )
    }

    private fun buildNativeBaseProfile(
        classpathUniverse: ClasspathUniverse,
        options: GeneratorOptions,
        processEffects: Set<JvmEffect>,
        waiverCount: Int,
        jvmProfileSha256: String,
    ): RuntimeProfileDocument {
        val annotations = linkedMapOf<String, String>()
        if (options.assertVendor) {
            annotations[RuntimeProfileDocument.ANNOTATION_MANAGED_BY] = "User"
        }
        annotations[RuntimeProfileDocument.ANNOTATION_SPEC_VERSION] = RuntimeProfileDocument.SBOB_SPEC_VERSION
        annotations[RuntimeProfileDocument.ANNOTATION_STATUS] = "completed"
        annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION] = "partial"
        annotations[RuntimeProfileDocument.ANNOTATION_PROVENANCE] = "graalvm-native-aot"
        annotations[RuntimeProfileDocument.ANNOTATION_WAIVER_COUNT] = waiverCount.toString()
        annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256] = classpathUniverse.canonicalContentSha256
        annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256] = jvmProfileSha256

        return RuntimeProfileDocument(
            metadata =
                RuntimeProfileDocument.Metadata(
                    name = options.profileName ?: sanitizeName(classpathUniverse.jarName),
                    labels =
                        linkedMapOf(
                            RuntimeProfileDocument.LABEL_SUBJECT_TYPE to RuntimeProfileDocument.SUBJECT_CONTAINER,
                            RuntimeProfileDocument.LABEL_FRAGMENT_CLASS to "base",
                        ),
                    annotations = annotations,
                ),
            spec =
                RuntimeProfileDocument.Spec(
                    architectures = options.architectures,
                    capabilities = emptyList(),
                    execs =
                        SbobPatternRenderer.renderExecs(
                            layout = PackagingLayout.NATIVE_BINARY,
                            jarName = classpathUniverse.jarName,
                            nativeBinaryPath = options.nativeBinaryPath,
                        ),
                    subtract =
                        SbobPatternRenderer.defaultSubtract(
                            layout = PackagingLayout.NATIVE_BINARY,
                            ioUringAbsent = JvmEffect.JVM_EFFECT_IO_URING !in processEffects,
                        ),
                ),
        )
    }

    private fun isObjectClassType(internalName: String): Boolean = !internalName.startsWith('[') && internalName !in primitiveDescriptors

    private fun convertAnalysisUniverse(universe: AnalysisUniverse): PointsToUniverseData {
        val instantiated = sortedSetOf<String>()
        val reachableClasses = sortedSetOf<String>()
        for (type in universe.types) {
            val internal = toInternalTypeName(type)
            if (type.isReachable && isObjectClassType(internal)) {
                reachableClasses.add(internal)
            }
            if (type.isInstantiated && isObjectClassType(internal)) {
                instantiated.add(internal)
            }
        }
        val activeMethods = universe.methods.filter { it.isImplementationInvoked || it.isReachable }
        val sigByMethod = IdentityHashMap<AnalysisMethod, MethodSignature>(activeMethods.size)
        val nativeBySig = linkedMapOf<MethodSignature, Boolean>()
        for (method in activeMethods) {
            val sig = toMethodSignature(method)
            sigByMethod[method] = sig
            val methodIsNative = (method.modifiers and ClassFile.ACC_NATIVE) != 0
            nativeBySig[sig] = (nativeBySig[sig] ?: false) || methodIsNative
        }
        val callersByCallee = collectCallersByCallee(activeMethods, sigByMethod)
        val nodes =
            nativeBySig.entries.map { (sig, isNative) ->
                PointsToMethodNode(
                    signature = sig,
                    callers = callersByCallee[sig].orEmpty(),
                    isNative = isNative,
                    isReachable = true,
                )
            }
        return PointsToUniverseData(
            instantiatedTypes = instantiated,
            reachableClasses = reachableClasses,
            invokedMethods = nodes,
        )
    }

    private fun collectCallersByCallee(
        activeMethods: List<AnalysisMethod>,
        sigByMethod: IdentityHashMap<AnalysisMethod, MethodSignature>,
    ): Map<MethodSignature, Set<MethodSignature>> {
        val callersByCallee = linkedMapOf<MethodSignature, MutableSet<MethodSignature>>()
        for (caller in activeMethods) {
            val callerSig = sigByMethod[caller]
            if (callerSig != null) {
                recordMethodInvokes(caller, callerSig, sigByMethod, callersByCallee)
            }
        }
        return callersByCallee
    }

    private fun recordMethodInvokes(
        caller: AnalysisMethod,
        callerSig: MethodSignature,
        sigByMethod: IdentityHashMap<AnalysisMethod, MethodSignature>,
        callersByCallee: MutableMap<MethodSignature, MutableSet<MethodSignature>>,
    ) {
        val invokes = caller.invokes ?: return
        for (invoke in invokes) {
            for (callee in invoke.allCallees.orEmpty()) {
                val calleeSig = sigByMethod[callee] ?: toMethodSignature(callee)
                callersByCallee.computeIfAbsent(calleeSig) { linkedSetOf() }.add(callerSig)
            }
        }
    }

    private fun toMethodSignature(method: AnalysisMethod): MethodSignature {
        val owner = toInternalTypeName(method.declaringClass)
        val sig = method.signature
        val params =
            buildString {
                append('(')
                val count = sig.getParameterCount(false)
                for (i in 0 until count) {
                    append(toDescriptor(sig.getParameterType(i).name))
                }
                append(')')
                append(toDescriptor(sig.returnType.name))
            }
        return MethodSignature(owner, method.name, params)
    }

    private fun toInternalTypeName(type: AnalysisType): String {
        val raw = type.name
        val clean =
            if (raw.startsWith('L') && raw.endsWith(';')) {
                raw.substring(1, raw.length - 1)
            } else {
                raw
            }
        return clean.replace('.', '/')
    }

    private fun toDescriptor(rawName: String): String =
        when {
            rawName in primitiveDescriptors -> rawName
            rawName.startsWith('[') -> rawName.replace('.', '/')
            rawName.startsWith('L') && rawName.endsWith(';') -> rawName.replace('.', '/')
            else -> "L${rawName.replace('.', '/')};"
        }

    private fun computeReachableFrom(
        seeds: Set<MethodSignature>,
        edges: Map<MethodSignature, Set<MethodSignature>>,
    ): Set<MethodSignature> {
        val seen = sortedSetOf<MethodSignature>()
        val queue = ArrayDeque<MethodSignature>()
        for (seed in seeds) {
            if (seen.add(seed)) {
                queue.addLast(seed)
            }
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            for (next in edges[cur].orEmpty()) {
                if (seen.add(next)) {
                    queue.addLast(next)
                }
            }
        }
        return seen
    }

    private fun computeWitnessParents(
        roots: Set<MethodSignature>,
        edges: Map<MethodSignature, Set<MethodSignature>>,
    ): Map<MethodSignature, MethodSignature?> {
        val parents = LinkedHashMap<MethodSignature, MethodSignature?>()
        val queue = ArrayDeque<MethodSignature>()
        for (r in roots.sorted()) {
            parents[r] = null
            queue.addLast(r)
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            for (callee in edges[cur].orEmpty()) {
                if (callee !in parents) {
                    parents[callee] = cur
                    queue.addLast(callee)
                }
            }
        }
        return parents
    }

    private fun collectPhase0PreInitClasses(
        reachable: Set<String>,
        matchedJniWaivers: Set<SbobWaivers.WaiverEntry>,
    ): Set<String> {
        val preInit = sortedSetOf<String>()
        if (reachable.any { it.startsWith("io/netty/channel/epoll/") }) {
            preInit.add("io/netty/channel/epoll/Epoll")
        }
        if (reachable.any { it.startsWith("io/netty/channel/uring/") }) {
            preInit.add("io/netty/channel/uring/IoUring")
        }
        if ("io/netty/util/NetUtil" in reachable) {
            preInit.add("io/netty/util/NetUtil")
        }
        for (waiver in matchedJniWaivers) {
            waiver.phase0PreInitClass?.let(preInit::add)
        }
        return preInit
    }

    private fun artifact(
        path: String,
        bytes: ByteArray,
    ): SbobSealManifest.ArtifactEntry =
        SbobSealManifest.ArtifactEntry(
            path = path,
            role = SbobSealManifest.ROLE_BY_PATH.getValue(path),
            sizeBytes = bytes.size.toLong(),
            sha256 = Sha256.hex(bytes),
        )

    private fun formatSortedLines(items: Collection<String>): String = if (items.isEmpty()) "" else items.sorted().joinToString("\n", postfix = "\n")

    private fun sanitizeName(raw: String): String {
        val clean = raw
            .removeSuffix(".jar")
            .lowercase()
            .replace(Regex("[^a-z0-9-]"), "-")
            .trim('-')
        return clean.ifEmpty { "spring-native-app" }
    }
}
