package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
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
) {
    private val parsedModels = HashMap<String, ClassModel>()
    private val subtypesMap = HashMap<String, MutableSet<String>>()
    private val methodsByClass = HashMap<String, MutableMap<String, MethodModel>>()
    private val jdkExpanded = HashSet<String>()
    private val subtypesCache = HashMap<String, Set<String>>()
    private val supertypesCache = HashMap<String, Set<String>>()
    private val methodResolutionCache = HashMap<MethodSignature, MethodSignature?>()
    private val methodSignaturesCache = HashMap<String, Set<MethodSignature>>()

    init {
        val cf = ClassFile.of()
        for (cls in universe.allClassNames) {
            val bytes = universe.findClassBytes(cls) ?: continue
            val model = cf.parse(bytes)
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

    fun findMethod(sig: MethodSignature): MethodModel? = methodsByClass[sig.owner]?.get("${sig.name}${sig.descriptor}")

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

    fun resolveMethodHierarchy(
        startOwner: String,
        name: String,
        descriptor: String,
    ): MethodSignature? {
        val cacheKey = MethodSignature(startOwner, name, descriptor)
        if (methodResolutionCache.containsKey(cacheKey)) {
            return methodResolutionCache[cacheKey]
        }
        val visited = HashSet<String>()
        val queue = ArrayDeque<String>()
        queue.add(startOwner)
        var resolved: MethodSignature? = null
        while (queue.isNotEmpty()) {
            val cls = queue.removeFirst()
            if (!visited.add(cls)) {
                continue
            }
            if (methodsByClass[cls]?.containsKey("$name$descriptor") == true) {
                resolved = MethodSignature(cls, name, descriptor)
                break
            }
            queue.addAll(directSupertypes(cls))
        }
        methodResolutionCache[cacheKey] = resolved
        return resolved
    }

    fun resolveReflectiveMethods(
        startOwner: String,
        name: String,
        parameterPrefix: String?,
    ): List<MethodSignature> {
        val out = ArrayList<MethodSignature>()
        val matchedDescriptors = HashSet<String>()
        val visited = HashSet<String>()
        val queue = ArrayDeque<String>()
        queue.add(startOwner)
        while (queue.isNotEmpty()) {
            val cls = queue.removeFirst()
            if (!visited.add(cls)) {
                continue
            }
            val matchedHere = collectDeclaredMatches(cls, name, parameterPrefix, matchedDescriptors, out)
            if (matchedHere && parameterPrefix != null) {
                break
            }
            queue.addAll(directSupertypes(cls))
        }
        return out
    }

    private fun collectDeclaredMatches(
        cls: String,
        name: String,
        parameterPrefix: String?,
        matchedDescriptors: MutableSet<String>,
        out: MutableList<MethodSignature>,
    ): Boolean {
        val classMethods = methodsByClass[cls] ?: return false
        var matched = false
        for (model in classMethods.values) {
            val mName = model.methodName().stringValue()
            val mDesc = model.methodTypeSymbol().descriptorString()
            val descMatches = parameterPrefix == null || mDesc.startsWith(parameterPrefix)
            if (mName == name && descMatches && matchedDescriptors.add(mDesc)) {
                out.add(MethodSignature(cls, mName, mDesc))
                matched = true
            }
        }
        return matched
    }

    fun resolveAllPublicMethods(startOwner: String): List<MethodSignature> {
        val out = ArrayList<MethodSignature>()
        val seenSignatures = HashSet<String>()
        val visited = HashSet<String>()
        val queue = ArrayDeque<String>()
        queue.add(startOwner)
        while (queue.isNotEmpty()) {
            val cls = queue.removeFirst()
            if (!visited.add(cls)) {
                continue
            }
            for (model in methodsByClass[cls]?.values.orEmpty()) {
                val mName = model.methodName().stringValue()
                val mDesc = model.methodTypeSymbol().descriptorString()
                val isPublic = (model.flags().flagsMask() and ClassFile.ACC_PUBLIC) != 0
                if (isPublic && mName != "<init>" && mName != "<clinit>" && seenSignatures.add("$mName$mDesc")) {
                    out.add(MethodSignature(cls, mName, mDesc))
                }
            }
            queue.addAll(directSupertypes(cls))
        }
        return out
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
