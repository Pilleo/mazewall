package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobJvmProfile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.NewMultiArrayInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.NewReferenceArrayInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Computes `appJdkModules` (bytecode-referenced JDK modules) and `jlinkModules`
 * (including required HotSpot agent, TLS, charset, and zipfs modules) while avoiding
 * raw constant-pool string scanning of dead methods.
 */
internal object JdkModuleClosure {
    private val hotspotRequiredModules =
        listOf(
            "java.instrument",
            "java.management",
            "jdk.management",
        )

    private val internalClassDescriptorRegex = Regex("""L([a-zA-Z0-9_/$]+);""")

    private class ModuleFlags {
        val appModules = sortedSetOf("java.base")
        var usesTls = false
        var usesCharsets = false
        var usesZipFs = false
    }

    fun compute(
        reachableClasses: Set<String>,
        hierarchy: HierarchyIndex,
        jdkIndex: JdkRuntimeIndex,
        layout: PackagingLayout,
        phaseAMethods: Set<MethodSignature> = emptySet(),
    ): SbobJvmProfile.JdkModules {
        val flags = ModuleFlags()
        val methodsByOwner = phaseAMethods.groupBy { it.owner }
        for (cls in reachableClasses) {
            val model = hierarchy.modelOf(cls) ?: continue
            scanClassModel(model, methodsByOwner[cls]?.toSet(), phaseAMethods.isNotEmpty(), jdkIndex, flags)
        }
        val jlinkModules = sortedSetOf<String>().apply { addAll(flags.appModules) }
        if (layout != PackagingLayout.NATIVE_BINARY) {
            jlinkModules.addAll(hotspotRequiredModules)
        }
        if (flags.usesTls) {
            jlinkModules.add("jdk.crypto.ec")
        }
        if (flags.usesCharsets) {
            jlinkModules.add("jdk.charsets")
        }
        if (flags.usesZipFs) {
            jlinkModules.add("jdk.zipfs")
        }
        return SbobJvmProfile.JdkModules(
            appJdkModules = flags.appModules.toList(),
            jlinkModules = jlinkModules.toList(),
        )
    }

    private fun scanClassModel(
        model: ClassModel,
        targetMethods: Set<MethodSignature>?,
        filterByReachableMethods: Boolean,
        jdkIndex: JdkRuntimeIndex,
        flags: ModuleFlags,
    ) {
        model.superclass().ifPresent { recordJdkClass(it.asInternalName(), jdkIndex, flags) }
        model.interfaces().forEach { recordJdkClass(it.asInternalName(), jdkIndex, flags) }
        for (field in model.fields()) {
            scanDescriptor(field.fieldTypeSymbol().descriptorString(), jdkIndex, flags)
        }
        val owner = model.thisClass().asInternalName()
        for (method in model.methods()) {
            val sig = MethodSignature(owner, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString())
            if (filterByReachableMethods && targetMethods?.contains(sig) != true) {
                continue
            }
            scanMethod(method, jdkIndex, flags)
        }
    }

    private fun scanMethod(
        method: MethodModel,
        jdkIndex: JdkRuntimeIndex,
        flags: ModuleFlags,
    ) {
        scanDescriptor(method.methodTypeSymbol().descriptorString(), jdkIndex, flags)
        val code = method.code().orElse(null) ?: return
        for (el in code.elementList()) {
            when (el) {
                is InvokeInstruction -> {
                    val owner = el.owner().asInternalName()
                    val name = el.name().stringValue()
                    recordJdkClass(owner, jdkIndex, flags)
                    recordSpecialJdkTrigger(owner, name, flags)
                    scanDescriptor(el.typeSymbol().descriptorString(), jdkIndex, flags)
                }
                is FieldInstruction -> {
                    recordJdkClass(el.owner().asInternalName(), jdkIndex, flags)
                    scanDescriptor(el.typeSymbol().descriptorString(), jdkIndex, flags)
                }
                is NewObjectInstruction -> recordJdkClass(el.className().asInternalName(), jdkIndex, flags)
                is TypeCheckInstruction -> scanDescriptor(el.type().asSymbol().descriptorString(), jdkIndex, flags)
                is NewReferenceArrayInstruction -> scanDescriptor(el.componentType().asSymbol().descriptorString(), jdkIndex, flags)
                is NewMultiArrayInstruction -> scanDescriptor(el.arrayType().asSymbol().descriptorString(), jdkIndex, flags)
                is ConstantInstruction -> scanConstant(el.constantValue(), jdkIndex, flags)
                is InvokeDynamicInstruction -> scanInvokeDynamic(el, jdkIndex, flags)
                is ExceptionCatch -> el.catchType().ifPresent { recordJdkClass(it.asInternalName(), jdkIndex, flags) }
                else -> Unit
            }
        }
    }

    private fun scanInvokeDynamic(
        indy: InvokeDynamicInstruction,
        jdkIndex: JdkRuntimeIndex,
        flags: ModuleFlags,
    ) {
        scanDescriptor(indy.typeSymbol().descriptorString(), jdkIndex, flags)
        scanConstant(indy.bootstrapMethod(), jdkIndex, flags)
        indy.bootstrapArgs().forEach { scanConstant(it, jdkIndex, flags) }
    }

    private fun scanConstant(
        value: Any?,
        jdkIndex: JdkRuntimeIndex,
        flags: ModuleFlags,
        depth: Int = 0,
        visited: MutableSet<DynamicConstantDesc<*>> = HashSet(),
    ) {
        if (depth > MAX_CONDY_DEPTH) return
        when (value) {
            is ClassDesc -> scanDescriptor(value.descriptorString(), jdkIndex, flags)
            is MethodTypeDesc -> scanDescriptor(value.descriptorString(), jdkIndex, flags)
            is DirectMethodHandleDesc -> {
                val owner = value.owner().descriptorString().removeSurrounding("L", ";")
                recordJdkClass(owner, jdkIndex, flags)
                recordSpecialJdkTrigger(owner, value.methodName(), flags)
                scanDescriptor(value.lookupDescriptor(), jdkIndex, flags)
            }
            is DynamicConstantDesc<*> ->
                if (visited.add(value)) {
                    scanDescriptor(value.constantType().descriptorString(), jdkIndex, flags)
                    scanConstant(value.bootstrapMethod(), jdkIndex, flags, depth + 1, visited)
                    value.bootstrapArgsList().forEach { scanConstant(it, jdkIndex, flags, depth + 1, visited) }
                }
            else -> Unit
        }
    }

    private const val MAX_CONDY_DEPTH = 16

    private fun recordSpecialJdkTrigger(
        owner: String,
        name: String,
        flags: ModuleFlags,
    ) {
        if (owner == "java/nio/charset/Charset" && name == "forName") {
            flags.usesCharsets = true
        } else if (owner == "java/nio/file/FileSystems" && name == "newFileSystem") {
            flags.usesZipFs = true
        }
    }

    private fun scanDescriptor(
        raw: String,
        jdkIndex: JdkRuntimeIndex,
        flags: ModuleFlags,
    ) {
        if (!raw.contains(';')) {
            return
        }
        for (match in internalClassDescriptorRegex.findAll(raw)) {
            recordJdkClass(match.groupValues[1], jdkIndex, flags)
        }
    }

    private fun recordJdkClass(
        internalName: String,
        jdkIndex: JdkRuntimeIndex,
        flags: ModuleFlags,
    ) {
        val mod = jdkIndex.owningModule(internalName) ?: return
        flags.appModules.add(mod)
        if (SinkCatalog.tlsTriggerPrefixes.any { internalName.startsWith(it) }) {
            flags.usesTls = true
        }
    }
}
