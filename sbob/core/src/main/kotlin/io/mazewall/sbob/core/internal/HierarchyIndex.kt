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
            subtypesMap.computeIfAbsent(sup.asInternalName()) { sortedSetOf() }.add(cls)
        }
        for (iface in model.interfaces()) {
            subtypesMap.computeIfAbsent(iface.asInternalName()) { sortedSetOf() }.add(cls)
        }
        val methodMap = linkedMapOf<String, MethodModel>()
        for (m in model.methods()) {
            methodMap["${m.methodName().stringValue()}${m.methodTypeSymbol().descriptorString()}"] = m
        }
        methodsByClass[cls] = methodMap
    }

    fun modelOf(cls: String): ClassModel? = parsedModels[cls]

    fun findMethod(sig: MethodSignature): MethodModel? = methodsByClass[sig.owner]?.get("${sig.name}${sig.descriptor}")

    fun methodSignaturesForClass(cls: String): Set<MethodSignature> =
        methodsByClass[cls]
            ?.keys
            ?.map { key ->
                val paren = key.indexOf('(')
                MethodSignature(cls, key.substring(0, paren), key.substring(paren))
            }?.toSet()
            .orEmpty()

    fun allMethodSignaturesMap(): Map<String, Set<MethodSignature>> = methodsByClass.keys.associateWith { methodSignaturesForClass(it) }

    fun subtypesOf(base: String): Set<String> {
        val collected = sortedSetOf<String>()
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
        return collected
    }

    fun resolveMethodHierarchy(
        startOwner: String,
        name: String,
        descriptor: String,
    ): MethodSignature? {
        val visited = HashSet<String>()
        val queue = ArrayDeque<String>()
        queue.add(startOwner)
        while (queue.isNotEmpty()) {
            val cls = queue.removeFirst()
            if (!visited.add(cls)) {
                continue
            }
            if (methodsByClass[cls]?.containsKey("$name$descriptor") == true) {
                return MethodSignature(cls, name, descriptor)
            }
            parsedModels[cls]?.let { m ->
                m.superclass().ifPresent { queue.add(it.asInternalName()) }
                m.interfaces().forEach { queue.add(it.asInternalName()) }
            } ?: jdkIndex.headerOf(cls)?.let { hdr ->
                hdr.superName?.let(queue::add)
                hdr.interfaces.forEach(queue::add)
            }
        }
        return null
    }
}
