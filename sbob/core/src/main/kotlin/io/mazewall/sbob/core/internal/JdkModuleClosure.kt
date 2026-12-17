package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobJvmProfile
import java.lang.classfile.ClassModel
import java.lang.classfile.constantpool.ClassEntry
import java.lang.classfile.constantpool.PoolEntry
import java.lang.classfile.constantpool.Utf8Entry

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Computes `appJdkModules` (bytecode-referenced JDK modules) and `jlinkModules`
 * (including required HotSpot agent and TLS modules) while excluding unused gadget modules.
 */
internal object JdkModuleClosure {
    private val hotspotRequiredModules = listOf(
        "java.instrument",
        "java.management",
        "jdk.management",
    )

    private val internalClassDescriptorRegex = Regex("""L([a-zA-Z0-9_/$]+);""")

    fun compute(
        reachableClasses: Set<String>,
        hierarchy: RtaCallGraphEngine.HierarchyIndex,
        jdkIndex: JdkRuntimeIndex,
        layout: PackagingLayout,
    ): SbobJvmProfile.JdkModules {
        val appModules = sortedSetOf("java.base")
        var usesTls = false
        for (cls in reachableClasses) {
            val model = hierarchy.modelOf(cls) ?: continue
            if (scanClassModel(model, jdkIndex, appModules)) {
                usesTls = true
            }
        }
        val jlinkModules = sortedSetOf<String>().apply { addAll(appModules) }
        if (layout != PackagingLayout.NATIVE_BINARY) {
            jlinkModules.addAll(hotspotRequiredModules)
        }
        if (usesTls) {
            jlinkModules.add("jdk.crypto.ec")
        }
        return SbobJvmProfile.JdkModules(
            appJdkModules = appModules.toList(),
            jlinkModules = jlinkModules.toList(),
        )
    }

    private fun scanClassModel(
        model: ClassModel,
        jdkIndex: JdkRuntimeIndex,
        outModules: MutableSet<String>,
    ): Boolean {
        val pool = model.constantPool()
        var usesTls = false
        for (index in 1 until pool.size()) {
            if (scanPoolEntry(pool.entryByIndex(index), jdkIndex, outModules)) {
                usesTls = true
            }
        }
        return usesTls
    }

    private fun scanPoolEntry(
        entry: PoolEntry,
        jdkIndex: JdkRuntimeIndex,
        outModules: MutableSet<String>,
    ): Boolean =
        when {
            entry is ClassEntry -> recordJdkClass(entry.asInternalName(), jdkIndex, outModules)
            entry is Utf8Entry -> scanUtf8Descriptors(entry.stringValue(), jdkIndex, outModules)
            else -> false
        }

    private fun scanUtf8Descriptors(
        raw: String,
        jdkIndex: JdkRuntimeIndex,
        outModules: MutableSet<String>,
    ): Boolean {
        if (!raw.contains(';')) {
            return false
        }
        var usesTls = false
        for (match in internalClassDescriptorRegex.findAll(raw)) {
            if (recordJdkClass(match.groupValues[1], jdkIndex, outModules)) {
                usesTls = true
            }
        }
        return usesTls
    }

    private fun recordJdkClass(
        internalName: String,
        jdkIndex: JdkRuntimeIndex,
        outModules: MutableSet<String>,
    ): Boolean {
        val mod = jdkIndex.owningModule(internalName) ?: return false
        outModules.add(mod)
        return SinkCatalog.tlsTriggerPrefixes.any { internalName.startsWith(it) }
    }
}
