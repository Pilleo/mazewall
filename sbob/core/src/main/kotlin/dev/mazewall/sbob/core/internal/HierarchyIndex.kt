package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Indexes all application, library, and synthetic classes in [ClasspathUniverse] along with subtype
 * edges and declared method metadata for Stage 3 RTA resolution, retaining compact headers and a
 * bounded LRU cache of parsed [ClassModel] instances so large JARs do not pin all bytecode in heap.
 */
internal class HierarchyIndex(
    private val universe: ClasspathUniverse,
    private val jdkIndex: JdkRuntimeIndex,
    val sinkCatalog: SinkCatalogTable = SinkCatalog.DEFAULT,
) {
    private class IndexedClassHeader(
        val superName: String?,
        val interfaces: List<String>,
        val classFlags: Int,
        val sourceFile: String?,
        val methodFlagsByKey: Map<String, Int>,
        val fieldKeys: Set<String>,
    )

    private class CachedClassModel(
        val model: ClassModel,
    ) {
        private var methodsByKey: Map<String, MethodModel>? = null

        fun findMethod(key: String): MethodModel? {
            val map =
                methodsByKey ?: run {
                    val methods = model.methods()
                    HashMap<String, MethodModel>(methods.size).also { built ->
                        for (m in methods) {
                            built["${m.methodName().stringValue()}${m.methodType().stringValue()}"] = m
                        }
                        methodsByKey = built
                    }
                }
            return map[key]
        }
    }

    private val classFile = ClassFile.of()
    private val headers = HashMap<String, IndexedClassHeader>()
    private val modelCache: MutableMap<String, CachedClassModel> =
        object : LinkedHashMap<String, CachedClassModel>(MODEL_CACHE_INITIAL_CAPACITY, CACHE_LOAD_FACTOR, true) {
            override fun removeEldestEntry(eldest: Map.Entry<String, CachedClassModel>): Boolean = size > MAX_MODEL_CACHE_ENTRIES
        }
    private val subtypesMap = HashMap<String, MutableSet<String>>()
    private val jdkExpanded = HashSet<String>()
    private val subtypesCache = HashMap<String, Set<String>>()
    private val supertypesCache = HashMap<String, Set<String>>()
    private val methodResolutionCache: MutableMap<MethodSignature, MethodSignature?> =
        object : LinkedHashMap<MethodSignature, MethodSignature?>(METHOD_RESOLUTION_CACHE_INITIAL_CAPACITY, CACHE_LOAD_FACTOR, true) {
            override fun removeEldestEntry(eldest: Map.Entry<MethodSignature, MethodSignature?>): Boolean = size > MAX_METHOD_RESOLUTION_CACHE_ENTRIES
        }
    private val sinkSubtypesCache: Set<String> by lazy(LazyThreadSafetyMode.NONE) {
        sinkCatalog.knownSinkOwners
            .flatMapTo(HashSet()) { owner -> subtypesOf(owner) }
            .filterTo(HashSet()) { it in headers }
    }

    init {
        for (cls in universe.allClassNames) {
            val bytes = universe.findClassBytes(cls) ?: continue
            val model = parseClassModel(classFile, cls, bytes)
            indexModel(cls, model)
            modelCache[cls] = CachedClassModel(model)
        }
    }

    private fun indexModel(
        cls: String,
        model: ClassModel,
    ) {
        val superName = model.superclass().map { it.asInternalName() }.orElse(null)
        if (superName != null) {
            subtypesMap.computeIfAbsent(superName) { HashSet() }.add(cls)
            expandJdkSuperBridge(superName)
        }
        val ifaceRefs = model.interfaces()
        val interfaces =
            if (ifaceRefs.isEmpty()) {
                emptyList()
            } else {
                ifaceRefs.map { iface ->
                    val ifaceName = iface.asInternalName()
                    subtypesMap.computeIfAbsent(ifaceName) { HashSet() }.add(cls)
                    expandJdkSuperBridge(ifaceName)
                    ifaceName
                }
            }
        val sourceFile =
            model
                .findAttribute(Attributes.sourceFile())
                .map { it.sourceFile().stringValue() }
                .orElse(null)
                ?.takeIf(XrayReportRenderer::isSafeSourceFileName)
        val methodFlags = extractMethodFlags(model)
        val fieldKeys = extractFieldKeys(model)
        headers[cls] = IndexedClassHeader(superName, interfaces, model.flags().flagsMask(), sourceFile, methodFlags, fieldKeys)
    }

    private fun expandJdkSuperBridge(startClass: String) {
        val queue = ArrayDeque<String>()
        if (startClass !in headers && jdkExpanded.add(startClass)) {
            queue.add(startClass)
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            val hdr = jdkIndex.headerOf(cur) ?: continue
            hdr.superName?.let { sup ->
                subtypesMap.computeIfAbsent(sup) { HashSet() }.add(cur)
                if (sup !in headers && jdkExpanded.add(sup)) {
                    queue.add(sup)
                }
            }
            for (iface in hdr.interfaces) {
                subtypesMap.computeIfAbsent(iface) { HashSet() }.add(cur)
                if (iface !in headers && jdkExpanded.add(iface)) {
                    queue.add(iface)
                }
            }
        }
    }

    fun hasClass(cls: String): Boolean = cls in headers

    fun superNameOf(cls: String): String? = headers[cls]?.superName

    fun classFlagsOf(cls: String): Int? = headers[cls]?.classFlags

    fun hasMethod(
        cls: String,
        name: String,
        descriptor: String,
    ): Boolean = headers[cls]?.methodFlagsByKey?.containsKey("$name$descriptor") == true

    fun methodFlagsOf(sig: MethodSignature): Int? = headers[sig.owner]?.methodFlagsByKey?.get("${sig.name}${sig.descriptor}")

    private fun cachedEntryOf(cls: String): CachedClassModel? {
        if (cls !in headers) return null
        return modelCache[cls]
            ?: universe.findClassBytes(cls)?.let { bytes ->
                CachedClassModel(parseClassModel(classFile, cls, bytes)).also { modelCache[cls] = it }
            }
    }

    fun modelOf(cls: String): ClassModel? = cachedEntryOf(cls)?.model

    /**
     * Returns the validated `SourceFile` basename attribute for [internalName], or `null` if absent
     * or unsafe (blank, path separators, `..`, `.`, control chars, or BiDi controls).
     */
    fun sourceFileOf(internalName: String): String? = headers[internalName]?.sourceFile

    fun findMethod(sig: MethodSignature): MethodModel? {
        val header = headers[sig.owner] ?: return null
        val key = "${sig.name}${sig.descriptor}"
        return if (key !in header.methodFlagsByKey) {
            null
        } else {
            cachedEntryOf(sig.owner)?.findMethod(key)
        }
    }

    fun resolveDeclaringFieldOwner(
        owner: String,
        fieldName: String,
        fieldDesc: String,
    ): String = findFieldOwnerDfs(owner, "$fieldName\u0000$fieldDesc", HashSet()) ?: owner

    private fun findFieldOwnerDfs(
        cur: String,
        fieldKey: String,
        visited: MutableSet<String>,
    ): String? {
        val header = if (visited.add(cur)) headers[cur] else null
        if (header == null) {
            return null
        }
        var found: String? = if (fieldKey in header.fieldKeys) cur else null
        val ifaceIter = header.interfaces.iterator()
        while (found == null && ifaceIter.hasNext()) {
            found = findFieldOwnerDfs(ifaceIter.next(), fieldKey, visited)
        }
        if (found == null && header.superName != null) {
            found = findFieldOwnerDfs(header.superName, fieldKey, visited)
        }
        return found
    }

    fun methodSignaturesForClass(cls: String): Set<MethodSignature> =
        headers[cls]
            ?.methodFlagsByKey
            ?.keys
            ?.mapTo(LinkedHashSet()) { key ->
                val paren = key.indexOf('(')
                MethodSignature(cls, key.substring(0, paren), key.substring(paren))
            }.orEmpty()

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
                headers[sub]
                    ?.methodFlagsByKey
                    ?.keys
                    .orEmpty()
                    .any { key -> key.startsWith("<init>(") && needle in key }
            } else {
                supertypesPlusSelf(sub).any { owner ->
                    headers[owner]
                        ?.methodFlagsByKey
                        ?.keys
                        .orEmpty()
                        .any { key -> needle in key }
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
        val header = headers[cls]
        if (header != null) {
            val out = ArrayList<String>(header.interfaces.size + 1)
            header.superName?.let(out::add)
            out.addAll(header.interfaces)
            return out
        }
        val hdr = jdkIndex.headerOf(cls) ?: return emptyList()
        val out = ArrayList<String>(hdr.interfaces.size + 1)
        hdr.superName?.let(out::add)
        out.addAll(hdr.interfaces)
        return out
    }

    private fun superclassChain(startOwner: String): List<String> {
        val chain = ArrayList<String>()
        val visited = HashSet<String>()
        var cur: String? = startOwner
        while (cur != null && visited.add(cur)) {
            chain.add(cur)
            cur = headers[cur]?.superName ?: jdkIndex.headerOf(cur)?.superName
        }
        return chain
    }

    private fun superinterfacesOfChain(classChain: List<String>): List<String> {
        val visited = HashSet<String>(classChain)
        val out = ArrayList<String>()
        val queue = ArrayDeque<String>()
        for (cls in classChain) {
            for (iface in headers[cls]?.interfaces ?: jdkIndex.headerOf(cls)?.interfaces.orEmpty()) {
                if (visited.add(iface)) {
                    queue.add(iface)
                }
            }
        }
        while (queue.isNotEmpty()) {
            val iface = queue.removeFirst()
            out.add(iface)
            for (parent in headers[iface]?.interfaces ?: jdkIndex.headerOf(iface)?.interfaces.orEmpty()) {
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
            val flags = headers[cls]?.methodFlagsByKey?.get(key) ?: continue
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
            val flags = headers[iface]?.methodFlagsByKey?.get(key) ?: continue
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
        val classMethods = headers[cls]?.methodFlagsByKey ?: return
        for ((key, flags) in classMethods) {
            val paren = key.indexOf('(')
            val mName = key.substring(0, paren)
            val mDesc = key.substring(paren)
            val descMatches = parameterPrefix == null || mDesc.startsWith(parameterPrefix)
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
            for ((key, flags) in headers[iface]?.methodFlagsByKey.orEmpty()) {
                val paren = key.indexOf('(')
                val mName = key.substring(0, paren)
                val mDesc = key.substring(paren)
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
            for ((sigKey, flags) in headers[cls]?.methodFlagsByKey.orEmpty()) {
                val paren = sigKey.indexOf('(')
                val mName = sigKey.substring(0, paren)
                val mDesc = sigKey.substring(paren)
                val isPublic = (flags and ClassFile.ACC_PUBLIC) != 0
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
            for ((sigKey, flags) in headers[iface]?.methodFlagsByKey.orEmpty()) {
                val paren = sigKey.indexOf('(')
                val mName = sigKey.substring(0, paren)
                val mDesc = sigKey.substring(paren)
                val isPublic = (flags and ClassFile.ACC_PUBLIC) != 0
                val isStatic = (flags and ClassFile.ACC_STATIC) != 0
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
        for (key in headers[owner]?.methodFlagsByKey?.keys.orEmpty()) {
            val paren = key.indexOf('(')
            val mName = key.substring(0, paren)
            if (mName != "<init>" && mName != "<clinit>") {
                out.add(MethodSignature(owner, mName, key.substring(paren)))
            }
        }
        return out
    }

    companion object {
        internal const val MAX_MODEL_CACHE_ENTRIES = 512
        internal const val MAX_METHOD_RESOLUTION_CACHE_ENTRIES = 16_384
        private const val MODEL_CACHE_INITIAL_CAPACITY = 256
        private const val METHOD_RESOLUTION_CACHE_INITIAL_CAPACITY = 1_024
        private const val CACHE_LOAD_FACTOR = 0.75f
    }
}

private fun parseClassModel(
    classFile: ClassFile,
    cls: String,
    bytes: ByteArray,
): ClassModel =
    try {
        classFile.parse(bytes)
    } catch (ex: IllegalArgumentException) {
        throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Corrupt classfile '$cls': ${ex.message.orEmpty()}", cause = ex)
    }

private fun extractMethodFlags(model: ClassModel): Map<String, Int> {
    val methods = model.methods()
    if (methods.isEmpty()) return emptyMap()
    val map = LinkedHashMap<String, Int>(methods.size)
    for (m in methods) {
        map["${m.methodName().stringValue()}${m.methodType().stringValue()}"] = m.flags().flagsMask()
    }
    return map
}

private fun extractFieldKeys(model: ClassModel): Set<String> {
    val fields = model.fields()
    if (fields.isEmpty()) return emptySet()
    val set = HashSet<String>(fields.size)
    for (f in fields) {
        set.add("${f.fieldName().stringValue()}\u0000${f.fieldType().stringValue()}")
    }
    return set
}
