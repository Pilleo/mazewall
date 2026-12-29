package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Indexes all application, library, and synthetic classes in [ClasspathUniverse] along with subtype
 * edges and declared methods for Stage 3 RTA resolution.
 */
internal class HierarchyIndex(
    private val universe: ClasspathUniverse,
    private val jdkIndex: JdkRuntimeIndex,
    val sinkCatalog: SinkCatalogTable = SinkCatalog.DEFAULT,
) {
    private val parsedModels = HashMap<String, ClassModel>()
    private val subtypesMap = HashMap<String, MutableSet<String>>()
    private val methodsByClass = HashMap<String, MutableMap<String, MethodModel>>()
    private val jdkExpanded = HashSet<String>()
    private val subtypesCache = HashMap<String, Set<String>>()
    private val supertypesCache = HashMap<String, Set<String>>()
    private val methodResolutionCache = HashMap<MethodSignature, MethodSignature?>()
    private val methodSignaturesCache = HashMap<String, Set<MethodSignature>>()
    private val sourceFileCache = HashMap<String, String?>()
    private val sinkSubtypesCache: Set<String> by lazy(LazyThreadSafetyMode.NONE) {
        sinkCatalog.knownSinkOwners
            .flatMapTo(HashSet()) { owner -> subtypesOf(owner) }
            .filterTo(HashSet()) { it in parsedModels }
    }

    init {
        val cf = ClassFile.of()
        for (cls in universe.allClassNames) {
            val bytes = universe.findClassBytes(cls) ?: continue
            val model =
                try {
                    cf.parse(bytes)
                } catch (ex: IllegalArgumentException) {
                    throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Corrupt classfile '$cls': ${ex.message.orEmpty()}", cause = ex)
                }
            parsedModels[cls] = model
            indexModel(cls, model)
        }
    }

    private fun indexModel(
        cls: String,
        model: ClassModel,
    ) {
        model.superclass().ifPresent { sup ->
            val supName = sup.asInternalName()
            subtypesMap.computeIfAbsent(supName) { HashSet() }.add(cls)
            expandJdkSuperBridge(supName)
        }
        for (iface in model.interfaces()) {
            val ifaceName = iface.asInternalName()
            subtypesMap.computeIfAbsent(ifaceName) { HashSet() }.add(cls)
            expandJdkSuperBridge(ifaceName)
        }
        val methodMap = linkedMapOf<String, MethodModel>()
        for (m in model.methods()) {
            methodMap["${m.methodName().stringValue()}${m.methodTypeSymbol().descriptorString()}"] = m
        }
        methodsByClass[cls] = methodMap
    }

    private fun expandJdkSuperBridge(startClass: String) {
        val queue = ArrayDeque<String>()
        if (startClass !in parsedModels && jdkExpanded.add(startClass)) {
            queue.add(startClass)
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            val hdr = jdkIndex.headerOf(cur) ?: continue
            hdr.superName?.let { sup ->
                subtypesMap.computeIfAbsent(sup) { HashSet() }.add(cur)
                if (sup !in parsedModels && jdkExpanded.add(sup)) {
                    queue.add(sup)
                }
            }
            for (iface in hdr.interfaces) {
                subtypesMap.computeIfAbsent(iface) { HashSet() }.add(cur)
                if (iface !in parsedModels && jdkExpanded.add(iface)) {
                    queue.add(iface)
                }
            }
        }
    }

    fun modelOf(cls: String): ClassModel? = parsedModels[cls]

    /**
     * Returns the validated `SourceFile` basename attribute for [internalName], or `null` if absent
     * or unsafe (blank, path separators, `..`, `.`, control chars, or BiDi controls).
     */
    fun sourceFileOf(internalName: String): String? {
        if (sourceFileCache.containsKey(internalName)) {
            return sourceFileCache[internalName]
        }
        val raw =
            parsedModels[internalName]
                ?.findAttribute(Attributes.sourceFile())
                ?.map { it.sourceFile().stringValue() }
                ?.orElse(null)
        val validated = raw?.takeIf(XrayReportRenderer::isSafeSourceFileName)
        sourceFileCache[internalName] = validated
        return validated
    }

    fun findMethod(sig: MethodSignature): MethodModel? = methodsByClass[sig.owner]?.get("${sig.name}${sig.descriptor}")

    fun resolveDeclaringFieldOwner(
        owner: String,
        fieldName: String,
        fieldDesc: String,
    ): String = findFieldOwnerDfs(owner, fieldName, fieldDesc, HashSet()) ?: owner

    private fun findFieldOwnerDfs(
        cur: String,
        fieldName: String,
        fieldDesc: String,
        visited: MutableSet<String>,
    ): String? {
        val model = if (visited.add(cur)) parsedModels[cur] else null
        if (model == null) {
            return null
        }
        val declaresField =
            model.fields().any {
                it.fieldName().stringValue() == fieldName && it.fieldTypeSymbol().descriptorString() == fieldDesc
            }
        var found: String? = if (declaresField) cur else null
        val ifaceIter = model.interfaces().iterator()
        while (found == null && ifaceIter.hasNext()) {
            found = findFieldOwnerDfs(ifaceIter.next().asInternalName(), fieldName, fieldDesc, visited)
        }
        if (found == null) {
            val supName = model.superclass().map { it.asInternalName() }.orElse(null)
            if (supName != null) {
                found = findFieldOwnerDfs(supName, fieldName, fieldDesc, visited)
            }
        }
        return found
    }

    fun methodSignaturesForClass(cls: String): Set<MethodSignature> =
        methodSignaturesCache.getOrPut(cls) {
            methodsByClass[cls]
                ?.keys
                ?.map { key ->
                    val paren = key.indexOf('(')
                    MethodSignature(cls, key.substring(0, paren), key.substring(paren))
                }?.toSet()
                .orEmpty()
        }

    fun subtypesOf(base: String): Set<String> =
        subtypesCache.getOrPut(base) {
            val collected = HashSet<String>()
            val queue = ArrayDeque<String>()
            queue.add(base)
            while (queue.isNotEmpty()) {
                val cur = queue.removeFirst()
                for (sub in subtypesMap[cur].orEmpty()) {
                    if (collected.add(sub)) {
                        queue.add(sub)
                    }
                }
            }
            collected
        }

    fun hasSinkSubtypeMethodReferencing(
        nonJdkInternalName: String,
        constructorsOnly: Boolean,
    ): Boolean {
        val needle = "L$nonJdkInternalName;"
        return sinkSubtypesCache.any { sub ->
            if (constructorsOnly) {
                methodsByClass[sub].orEmpty().keys.any { key -> key.startsWith("<init>(") && needle in key }
            } else {
                supertypesPlusSelf(sub).any { owner ->
                    methodsByClass[owner].orEmpty().keys.any { key -> needle in key }
                }
            }
        }
    }

    fun supertypesPlusSelf(internalName: String): Set<String> =
        supertypesCache.getOrPut(internalName) {
            val collected = HashSet<String>()
            val queue = ArrayDeque<String>()
            if (collected.add(internalName)) {
                queue.add(internalName)
            }
            while (queue.isNotEmpty()) {
                val cur = queue.removeFirst()
                directSupertypes(cur).forEach { sup ->
                    if (collected.add(sup)) {
                        queue.add(sup)
                    }
                }
            }
            collected
        }

    fun directSupertypes(cls: String): List<String> {
        val model = parsedModels[cls]
        if (model != null) {
            val out = ArrayList<String>(model.interfaces().size + 1)
            model.superclass().ifPresent { out.add(it.asInternalName()) }
            model.interfaces().forEach { out.add(it.asInternalName()) }
            return out
        }
        val hdr = jdkIndex.headerOf(cls) ?: return emptyList()
        val out = ArrayList<String>(hdr.interfaces.size + 1)
        hdr.superName?.let(out::add)
        out.addAll(hdr.interfaces)
        return out
    }

    private fun directSuperclass(cls: String): String? {
        val model = parsedModels[cls]
        if (model != null) {
            return model.superclass().map { it.asInternalName() }.orElse(null)
        }
        return jdkIndex.headerOf(cls)?.superName
    }

    private fun directInterfaces(cls: String): List<String> {
        val model = parsedModels[cls]
        if (model != null) {
            return model.interfaces().map { it.asInternalName() }
        }
        return jdkIndex.headerOf(cls)?.interfaces.orEmpty()
    }

    private fun superclassChain(startOwner: String): List<String> {
        val chain = ArrayList<String>()
        val visited = HashSet<String>()
        var cur: String? = startOwner
        while (cur != null && visited.add(cur)) {
            chain.add(cur)
            cur = directSuperclass(cur)
        }
        return chain
    }

    private fun superinterfacesOfChain(classChain: List<String>): List<String> {
        val visited = HashSet<String>(classChain)
        val out = ArrayList<String>()
        val queue = ArrayDeque<String>()
        for (cls in classChain) {
            for (iface in directInterfaces(cls)) {
                if (visited.add(iface)) {
                    queue.add(iface)
                }
            }
        }
        while (queue.isNotEmpty()) {
            val iface = queue.removeFirst()
            out.add(iface)
            for (parent in directInterfaces(iface)) {
                if (visited.add(parent)) {
                    queue.add(parent)
                }
            }
        }
        return out
    }

    private fun isMostSpecific(
        candidate: String,
        pool: Set<String>,
    ): Boolean = pool.all { other -> other == candidate || candidate !in supertypesPlusSelf(other) }

    fun resolveMethodHierarchy(
        startOwner: String,
        name: String,
        descriptor: String,
    ): MethodSignature? {
        val cacheKey = MethodSignature(startOwner, name, descriptor)
        if (methodResolutionCache.containsKey(cacheKey)) {
            return methodResolutionCache[cacheKey]
        }
        val key = "$name$descriptor"
        val chain = superclassChain(startOwner)
        val resolved =
            resolveInClassChain(chain, startOwner, key, name, descriptor)
                ?: resolveInSuperinterfaces(chain, key, name, descriptor)
        methodResolutionCache[cacheKey] = resolved
        return resolved
    }

    private fun resolveInClassChain(
        chain: List<String>,
        startOwner: String,
        key: String,
        name: String,
        descriptor: String,
    ): MethodSignature? {
        var abstractFallback: MethodSignature? = null
        for (cls in chain) {
            val model = methodsByClass[cls]?.get(key) ?: continue
            val flags = model.flags().flagsMask()
            if (cls != startOwner && (flags and ClassFile.ACC_PRIVATE) != 0) {
                continue
            }
            if ((flags and ClassFile.ACC_ABSTRACT) == 0) {
                return MethodSignature(cls, name, descriptor)
            }
            if (abstractFallback == null) {
                abstractFallback = MethodSignature(cls, name, descriptor)
            }
        }
        return abstractFallback
    }

    private fun resolveInSuperinterfaces(
        chain: List<String>,
        key: String,
        name: String,
        descriptor: String,
    ): MethodSignature? {
        val concrete = linkedSetOf<String>()
        val abstractOnly = linkedSetOf<String>()
        for (iface in superinterfacesOfChain(chain)) {
            val model = methodsByClass[iface]?.get(key) ?: continue
            val flags = model.flags().flagsMask()
            if ((flags and (ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC)) != 0) {
                continue
            }
            if ((flags and ClassFile.ACC_ABSTRACT) == 0) {
                concrete.add(iface)
            } else {
                abstractOnly.add(iface)
            }
        }
        val concreteWinner = concrete.filter { isMostSpecific(it, concrete) }.minOrNull()
        if (concreteWinner != null) {
            return MethodSignature(concreteWinner, name, descriptor)
        }
        val abstractWinner = abstractOnly.filter { isMostSpecific(it, abstractOnly) }.minOrNull()
        return abstractWinner?.let { MethodSignature(it, name, descriptor) }
    }

    fun resolveReflectiveMethods(
        startOwner: String,
        name: String,
        parameterPrefix: String?,
    ): List<MethodSignature> {
        val out = ArrayList<MethodSignature>()
        val chain = superclassChain(startOwner)
        val matchedConcrete = HashSet<String>()
        val abstractCandidates = LinkedHashMap<String, MethodSignature>()
        for (cls in chain) {
            collectClassReflectiveMatches(cls, cls == startOwner, name, parameterPrefix, matchedConcrete, abstractCandidates, out)
        }
        if (parameterPrefix != null && matchedConcrete.isNotEmpty()) {
            return out
        }
        collectInterfaceReflectiveMatches(chain, name, parameterPrefix, matchedConcrete, abstractCandidates, out)
        for ((desc, sig) in abstractCandidates) {
            if (desc !in matchedConcrete) {
                out.add(sig)
            }
        }
        return out
    }

    private fun collectClassReflectiveMatches(
        cls: String,
        isStartOwner: Boolean,
        name: String,
        parameterPrefix: String?,
        matchedConcrete: MutableSet<String>,
        abstractCandidates: MutableMap<String, MethodSignature>,
        out: MutableList<MethodSignature>,
    ) {
        val classMethods = methodsByClass[cls] ?: return
        for (model in classMethods.values) {
            val mName = model.methodName().stringValue()
            val mDesc = model.methodTypeSymbol().descriptorString()
            val descMatches = parameterPrefix == null || mDesc.startsWith(parameterPrefix)
            val flags = model.flags().flagsMask()
            val visible = isStartOwner || (flags and ClassFile.ACC_PRIVATE) == 0
            if (mName != name || !descMatches || !visible || mDesc in matchedConcrete) {
                continue
            }
            if ((flags and ClassFile.ACC_ABSTRACT) == 0) {
                matchedConcrete.add(mDesc)
                out.add(MethodSignature(cls, mName, mDesc))
            } else {
                abstractCandidates.putIfAbsent(mDesc, MethodSignature(cls, mName, mDesc))
            }
        }
    }

    private fun collectInterfaceReflectiveMatches(
        chain: List<String>,
        name: String,
        parameterPrefix: String?,
        matchedConcrete: MutableSet<String>,
        abstractCandidates: MutableMap<String, MethodSignature>,
        out: MutableList<MethodSignature>,
    ) {
        val concreteByDesc = LinkedHashMap<String, MutableSet<String>>()
        for (iface in superinterfacesOfChain(chain)) {
            for (model in methodsByClass[iface]?.values.orEmpty()) {
                val mName = model.methodName().stringValue()
                val mDesc = model.methodTypeSymbol().descriptorString()
                val flags = model.flags().flagsMask()
                val descMatches = parameterPrefix == null || mDesc.startsWith(parameterPrefix)
                val inheritable = (flags and (ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC)) == 0
                if (mName != name || !descMatches || !inheritable || mDesc in matchedConcrete) {
                    continue
                }
                if ((flags and ClassFile.ACC_ABSTRACT) == 0) {
                    concreteByDesc.computeIfAbsent(mDesc) { linkedSetOf() }.add(iface)
                } else {
                    abstractCandidates.putIfAbsent(mDesc, MethodSignature(iface, mName, mDesc))
                }
            }
        }
        for ((desc, ifaces) in concreteByDesc) {
            val winner = ifaces.filter { isMostSpecific(it, ifaces) }.minOrNull() ?: continue
            matchedConcrete.add(desc)
            out.add(MethodSignature(winner, name, desc))
        }
    }

    fun resolveAllPublicMethods(startOwner: String): List<MethodSignature> {
        val out = ArrayList<MethodSignature>()
        val chain = superclassChain(startOwner)
        val matchedConcrete = HashSet<String>()
        val abstractCandidates = LinkedHashMap<String, MethodSignature>()
        for (cls in chain) {
            for (model in methodsByClass[cls]?.values.orEmpty()) {
                val mName = model.methodName().stringValue()
                val mDesc = model.methodTypeSymbol().descriptorString()
                val flags = model.flags().flagsMask()
                val isPublic = (flags and ClassFile.ACC_PUBLIC) != 0
                val sigKey = "$mName$mDesc"
                if (!isPublic || mName == "<init>" || mName == "<clinit>" || sigKey in matchedConcrete) {
                    continue
                }
                if ((flags and ClassFile.ACC_ABSTRACT) == 0) {
                    matchedConcrete.add(sigKey)
                    out.add(MethodSignature(cls, mName, mDesc))
                } else {
                    abstractCandidates.putIfAbsent(sigKey, MethodSignature(cls, mName, mDesc))
                }
            }
        }
        collectInterfacePublicMatches(chain, matchedConcrete, abstractCandidates, out)
        for ((sigKey, sig) in abstractCandidates) {
            if (sigKey !in matchedConcrete) {
                out.add(sig)
            }
        }
        return out
    }

    private fun collectInterfacePublicMatches(
        chain: List<String>,
        matchedConcrete: MutableSet<String>,
        abstractCandidates: MutableMap<String, MethodSignature>,
        out: MutableList<MethodSignature>,
    ) {
        val concreteBySig = LinkedHashMap<String, MutableSet<String>>()
        val sigParts = HashMap<String, Pair<String, String>>()
        for (iface in superinterfacesOfChain(chain)) {
            for (model in methodsByClass[iface]?.values.orEmpty()) {
                val mName = model.methodName().stringValue()
                val mDesc = model.methodTypeSymbol().descriptorString()
                val flags = model.flags().flagsMask()
                val isPublic = (flags and ClassFile.ACC_PUBLIC) != 0
                val isStatic = (flags and ClassFile.ACC_STATIC) != 0
                val sigKey = "$mName$mDesc"
                if (!isPublic || isStatic || mName == "<init>" || mName == "<clinit>" || sigKey in matchedConcrete) {
                    continue
                }
                sigParts.putIfAbsent(sigKey, mName to mDesc)
                if ((flags and ClassFile.ACC_ABSTRACT) == 0) {
                    concreteBySig.computeIfAbsent(sigKey) { linkedSetOf() }.add(iface)
                } else {
                    abstractCandidates.putIfAbsent(sigKey, MethodSignature(iface, mName, mDesc))
                }
            }
        }
        for ((sigKey, ifaces) in concreteBySig) {
            val winner = ifaces.filter { isMostSpecific(it, ifaces) }.minOrNull() ?: continue
            val (mName, mDesc) = sigParts.getValue(sigKey)
            matchedConcrete.add(sigKey)
            out.add(MethodSignature(winner, mName, mDesc))
        }
    }

    fun resolveAllDeclaredMethods(owner: String): List<MethodSignature> {
        val out = ArrayList<MethodSignature>()
        for (model in methodsByClass[owner]?.values.orEmpty()) {
            val mName = model.methodName().stringValue()
            if (mName != "<init>" && mName != "<clinit>") {
                out.add(MethodSignature(owner, mName, model.methodTypeSymbol().descriptorString()))
            }
        }
        return out
    }
}
