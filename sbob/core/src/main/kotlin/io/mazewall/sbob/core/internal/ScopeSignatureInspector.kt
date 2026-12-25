package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import java.lang.classfile.Attributes
import java.lang.classfile.Signature
import java.lang.classfile.attribute.RecordComponentInfo
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal object ScopeSignatureInspector {
    private val asyncReturnTypes =
        setOf(
            "java/util/concurrent/Future",
            "java/util/concurrent/CompletionStage",
            "java/util/concurrent/Flow\$Publisher",
            "org/reactivestreams/Publisher",
        )

    private val liveHandleTypes =
        setOf(
            "java/io/InputStream",
            "java/io/OutputStream",
            "java/io/Reader",
            "java/io/Writer",
            "java/io/RandomAccessFile",
            "java/io/FileDescriptor",
            "java/nio/channels/Channel",
            "java/net/Socket",
            "java/net/ServerSocket",
            "java/net/DatagramSocket",
            "java/sql/Connection",
            "java/sql/Statement",
            "java/sql/ResultSet",
            "javax/sql/DataSource",
            "javax/sql/PooledConnection",
        )

    private val allowedInMemoryStreams =
        setOf(
            "java/io/ByteArrayInputStream",
            "java/io/ByteArrayOutputStream",
            "java/io/StringReader",
            "java/io/StringWriter",
            "java/io/CharArrayReader",
            "java/io/CharArrayWriter",
        )

    fun formatDisplaySignature(sig: MethodSignature): String {
        val mtd = MethodTypeDesc.ofDescriptor(sig.descriptor)
        val ownerDisplay = sig.owner.replace('/', '.')
        val params = mtd.parameterList().joinToString(", ") { shortTypeName(it) }
        val ret = shortTypeName(mtd.returnType())
        return "$ownerDisplay.${sig.name}($params): $ret"
    }

    fun formatShortCall(sig: MethodSignature): String {
        val mtd = MethodTypeDesc.ofDescriptor(sig.descriptor)
        val ownerShort = sig.owner.substringAfterLast('/')
        val params = mtd.parameterList().joinToString(", ") { shortTypeName(it) }
        return "$ownerShort.${sig.name}($params)"
    }

    fun findAsyncSignatureIssue(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): String? {
        val mtd = MethodTypeDesc.ofDescriptor(sig.descriptor)
        val params = mtd.parameterList()
        if (params.lastOrNull()?.descriptorString() == "Lkotlin/coroutines/Continuation;") {
            return "Kotlin suspend function (takes Continuation and may resume on another thread)"
        }
        val retInternal = internalClassNameOf(mtd.returnType()) ?: return null
        val matched = hierarchy.supertypesPlusSelf(retInternal).firstOrNull { it in asyncReturnTypes }
        return matched?.let {
            "Returns ${it.replace('/', '.')} (work can finish on a different thread outside the sandbox)"
        }
    }

    fun findLiveHandleSignatureIssues(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): List<String> {
        val issues = LinkedHashSet<String>()
        val mtd = MethodTypeDesc.ofDescriptor(sig.descriptor)
        val paramDescs = mtd.parameterList()
        for (idx in paramDescs.indices) {
            inspectClassDesc(paramDescs[idx], "parameter #${idx + 1}", hierarchy, issues)
        }
        inspectClassDesc(mtd.returnType(), "return type", hierarchy, issues)

        val methodModel = hierarchy.findMethod(sig)
        methodModel?.findAttribute(Attributes.signature())?.ifPresent { sigAttr ->
            val genericSig = sigAttr.asMethodSignature()
            for (idx in genericSig.arguments().indices) {
                inspectGenericSignature(genericSig.arguments()[idx], "parameter #${idx + 1} generic type", hierarchy, issues)
            }
            inspectGenericSignature(genericSig.result(), "return generic type", hierarchy, issues)
        }
        return issues.toList()
    }

    private fun inspectClassDesc(
        desc: ClassDesc,
        label: String,
        hierarchy: HierarchyIndex,
        issues: MutableSet<String>,
    ) {
        val internal = internalClassNameOf(desc) ?: return
        checkLiveHandleType(internal, label, hierarchy, issues)
        inspectRecordComponents(internal, label, hierarchy, issues)
    }

    private fun inspectRecordComponents(
        internal: String,
        parentLabel: String,
        hierarchy: HierarchyIndex,
        issues: MutableSet<String>,
    ) {
        val model = hierarchy.modelOf(internal) ?: return
        val recordAttr = model.findAttribute(Attributes.record()).orElse(null) ?: return
        for (component in recordAttr.components()) {
            inspectSingleRecordComponent(internal, component, parentLabel, hierarchy, issues)
        }
    }

    private fun inspectSingleRecordComponent(
        recordClass: String,
        component: RecordComponentInfo,
        parentLabel: String,
        hierarchy: HierarchyIndex,
        issues: MutableSet<String>,
    ) {
        val compLabel = "$parentLabel record ${recordClass.substringAfterLast('/')}.${component.name().stringValue()}"
        val compInternal = internalClassNameOf(component.descriptorSymbol())
        if (compInternal != null) {
            checkLiveHandleType(compInternal, compLabel, hierarchy, issues)
        }
        component.findAttribute(Attributes.signature()).ifPresent { sigAttr ->
            inspectGenericSignature(sigAttr.asTypeSignature(), "$compLabel generic type", hierarchy, issues)
        }
    }

    private fun inspectGenericSignature(
        sig: Signature,
        label: String,
        hierarchy: HierarchyIndex,
        issues: MutableSet<String>,
    ) {
        when (sig) {
            is Signature.ClassTypeSig -> {
                val internal = internalClassNameOf(sig.classDesc())
                if (internal != null) {
                    checkLiveHandleType(internal, label, hierarchy, issues)
                }
                for (arg in sig.typeArgs()) {
                    if (arg is Signature.TypeArg.Bounded) {
                        inspectGenericSignature(arg.boundType(), label, hierarchy, issues)
                    }
                }
            }
            is Signature.ArrayTypeSig -> inspectGenericSignature(sig.componentSignature(), label, hierarchy, issues)
            is Signature.BaseTypeSig, is Signature.TypeVarSig -> Unit
        }
    }

    private fun checkLiveHandleType(
        internal: String,
        label: String,
        hierarchy: HierarchyIndex,
        issues: MutableSet<String>,
    ) {
        if (internal in allowedInMemoryStreams) {
            return
        }
        val matched = hierarchy.supertypesPlusSelf(internal).firstOrNull { it in liveHandleTypes } ?: return
        issues.add(
            "$label uses ${internal.replace('/', '.')} (a live ${matched.substringAfterLast('/')} handle already opened outside the sandbox)",
        )
    }

    private fun internalClassNameOf(desc: ClassDesc): String? {
        var cur = desc
        while (cur.isArray) {
            cur = cur.componentType()
        }
        if (cur.isPrimitive) {
            return null
        }
        val raw = cur.descriptorString()
        return if (raw.startsWith('L') && raw.endsWith(';')) {
            raw.substring(1, raw.length - 1)
        } else {
            null
        }
    }

    private fun shortTypeName(desc: ClassDesc): String {
        if (desc.isArray) {
            return "${shortTypeName(desc.componentType())}[]"
        }
        if (desc.isPrimitive) {
            return desc.displayName()
        }
        return desc.displayName().substringAfterLast('.')
    }
}
