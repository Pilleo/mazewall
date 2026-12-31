package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import java.lang.classfile.Attributes
import java.lang.classfile.MethodModel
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
            "java/util/concurrent/StructuredTaskScope\$Subtask",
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
            "java/nio/channels/Selector",
            "java/nio/file/DirectoryStream",
            "java/nio/file/WatchService",
            "java/nio/MappedByteBuffer",
            "java/net/Socket",
            "java/net/ServerSocket",
            "java/net/DatagramSocket",
            "java/net/URLConnection",
            "java/net/http/HttpClient",
            "java/lang/Process",
            "java/util/zip/ZipFile",
            "java/sql/Blob",
            "java/sql/Clob",
            "java/sql/Connection",
            "java/sql/Statement",
            "java/sql/ResultSet",
            "javax/sql/DataSource",
            "javax/sql/ConnectionPoolDataSource",
            "javax/sql/XADataSource",
            "javax/sql/PooledConnection",
            "javax/sql/XAConnection",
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

    private class WalkContext(
        val hierarchy: HierarchyIndex,
        val typeVarBounds: MutableMap<String, List<Signature>>,
        val visitedRecords: MutableSet<String> = HashSet(),
        val visitedTypeVars: MutableSet<String> = HashSet(),
        val onType: (internal: String, label: String) -> Unit,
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

    fun matchLiveHandleType(
        descriptorString: String,
        hierarchy: HierarchyIndex,
    ): Pair<String, String>? {
        var desc = descriptorString
        while (desc.startsWith('[')) {
            desc = desc.substring(1)
        }
        if (!desc.startsWith('L') || !desc.endsWith(';')) {
            return null
        }
        val internal = desc.substring(1, desc.length - 1)
        return if (internal in allowedInMemoryStreams) {
            null
        } else {
            hierarchy.supertypesPlusSelf(internal).firstOrNull { it in liveHandleTypes }?.let { internal to it }
        }
    }

    fun findAsyncSignatureIssue(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): String? {
        val mtd = MethodTypeDesc.ofDescriptor(sig.descriptor)
        if (mtd.parameterList().any { it.descriptorString() == "Lkotlin/coroutines/Continuation;" }) {
            return "Kotlin suspend function (takes Continuation and may resume on another thread)"
        }
        var found: String? = null
        val (declaringSig, methodModel) = resolveDeclaringMethod(sig, hierarchy) ?: (sig to null)
        val bounds = buildTypeVarBounds(declaringSig.owner, methodModel, hierarchy)
        val ctx =
            WalkContext(hierarchy, bounds) { internal, label ->
                if (found == null) {
                    val matched = hierarchy.supertypesPlusSelf(internal).firstOrNull { it in asyncReturnTypes }
                    if (matched != null) {
                        found =
                            "$label exposes ${matched.replace('/', '.')} " +
                            "(work can finish on a different thread outside the sandbox)"
                    }
                }
            }
        internalClassNameOf(mtd.returnType())?.let { retInternal ->
            ctx.onType(retInternal, "Return type")
            if (found == null) {
                walkRecordComponents(retInternal, "Return type", ctx)
            }
        }
        if (found == null) {
            methodModel?.findAttribute(Attributes.signature())?.ifPresent { sigAttr ->
                walkGenericSignature(sigAttr.asMethodSignature().result(), "Return generic type", ctx)
            }
        }
        return found
    }

    fun findLiveHandleSignatureIssues(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): List<String> {
        val issues = LinkedHashSet<String>()
        val mtd = MethodTypeDesc.ofDescriptor(sig.descriptor)
        val (declaringSig, methodModel) = resolveDeclaringMethod(sig, hierarchy) ?: (sig to null)
        val bounds = buildTypeVarBounds(declaringSig.owner, methodModel, hierarchy)
        val paramDescs = mtd.parameterList()
        for (idx in paramDescs.indices) {
            inspectClassDesc(paramDescs[idx], "parameter #${idx + 1}", hierarchy, bounds, issues)
        }
        inspectClassDesc(mtd.returnType(), "return type", hierarchy, bounds, issues)

        methodModel?.findAttribute(Attributes.signature())?.ifPresent { sigAttr ->
            val genericSig = sigAttr.asMethodSignature()
            for (idx in genericSig.arguments().indices) {
                val ctx = makeLiveHandleContext(hierarchy, bounds, issues)
                walkGenericSignature(genericSig.arguments()[idx], "parameter #${idx + 1} generic type", ctx)
            }
            val retCtx = makeLiveHandleContext(hierarchy, bounds, issues)
            walkGenericSignature(genericSig.result(), "return generic type", retCtx)
        }
        return issues.toList()
    }

    private fun resolveDeclaringMethod(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): Pair<MethodSignature, MethodModel>? =
        hierarchy.findMethod(sig)?.let { sig to it }
            ?: hierarchy.resolveMethodHierarchy(sig.owner, sig.name, sig.descriptor)?.let { resolved ->
                hierarchy.findMethod(resolved)?.let { resolved to it }
            }

    private fun buildTypeVarBounds(
        declaringOwner: String,
        methodModel: MethodModel?,
        hierarchy: HierarchyIndex,
    ): MutableMap<String, List<Signature>> {
        val bounds = HashMap<String, List<Signature>>()
        methodModel?.findAttribute(Attributes.signature())?.ifPresent { sigAttr ->
            addTypeParams(sigAttr.asMethodSignature().typeParameters(), bounds, overwrite = true)
        }
        hierarchy.modelOf(declaringOwner)?.findAttribute(Attributes.signature())?.ifPresent { sigAttr ->
            addTypeParams(sigAttr.asClassSignature().typeParameters(), bounds, overwrite = false)
        }
        return bounds
    }

    private fun addTypeParams(
        typeParams: List<Signature.TypeParam>,
        bounds: MutableMap<String, List<Signature>>,
        overwrite: Boolean,
    ) {
        for (tp in typeParams) {
            val id = tp.identifier()
            if (!overwrite && bounds.containsKey(id)) continue
            val list = ArrayList<Signature>(tp.interfaceBounds().size + 1)
            tp.classBound().ifPresent(list::add)
            list.addAll(tp.interfaceBounds())
            bounds[id] = list
        }
    }

    private fun makeLiveHandleContext(
        hierarchy: HierarchyIndex,
        bounds: Map<String, List<Signature>>,
        issues: MutableSet<String>,
    ): WalkContext =
        WalkContext(hierarchy, bounds.toMutableMap()) { internal, label ->
            checkLiveHandleType(internal, label, hierarchy, issues)
        }

    private fun inspectClassDesc(
        desc: ClassDesc,
        label: String,
        hierarchy: HierarchyIndex,
        bounds: Map<String, List<Signature>>,
        issues: MutableSet<String>,
    ) {
        val internal = internalClassNameOf(desc) ?: return
        checkLiveHandleType(internal, label, hierarchy, issues)
        walkRecordComponents(internal, label, makeLiveHandleContext(hierarchy, bounds, issues))
    }

    private fun walkRecordComponents(
        internal: String,
        parentLabel: String,
        ctx: WalkContext,
    ) {
        if (!ctx.visitedRecords.add(internal)) return
        val model = ctx.hierarchy.modelOf(internal) ?: return
        val recordAttr = model.findAttribute(Attributes.record()).orElse(null) ?: return
        val saved = HashMap<String, List<Signature>?>()
        model.findAttribute(Attributes.signature()).ifPresent { sigAttr ->
            for (tp in sigAttr.asClassSignature().typeParameters()) {
                val id = tp.identifier()
                saved.putIfAbsent(id, ctx.typeVarBounds[id])
                val list = ArrayList<Signature>(tp.interfaceBounds().size + 1)
                tp.classBound().ifPresent(list::add)
                list.addAll(tp.interfaceBounds())
                ctx.typeVarBounds[id] = list
            }
        }
        try {
            for (component in recordAttr.components()) {
                inspectSingleRecordComponent(internal, component, parentLabel, ctx)
            }
        } finally {
            for ((k, prev) in saved) {
                if (prev == null) ctx.typeVarBounds.remove(k) else ctx.typeVarBounds[k] = prev
            }
        }
    }

    private fun inspectSingleRecordComponent(
        recordClass: String,
        component: RecordComponentInfo,
        parentLabel: String,
        ctx: WalkContext,
    ) {
        val compLabel = "$parentLabel record ${recordClass.substringAfterLast('/')}.${component.name().stringValue()}"
        val compInternal = internalClassNameOf(component.descriptorSymbol())
        if (compInternal != null) {
            ctx.onType(compInternal, compLabel)
            walkRecordComponents(compInternal, compLabel, ctx)
        }
        component.findAttribute(Attributes.signature()).ifPresent { sigAttr ->
            walkGenericSignature(sigAttr.asTypeSignature(), "$compLabel generic type", ctx)
        }
    }

    private fun walkGenericSignature(
        sig: Signature,
        label: String,
        ctx: WalkContext,
    ) {
        when (sig) {
            is Signature.ClassTypeSig -> walkClassTypeSig(sig, label, ctx)
            is Signature.ArrayTypeSig -> walkGenericSignature(sig.componentSignature(), label, ctx)
            is Signature.TypeVarSig -> {
                val id = sig.identifier()
                if (!ctx.visitedTypeVars.add(id)) return
                try {
                    ctx.typeVarBounds[id].orEmpty().forEach { bound -> walkGenericSignature(bound, label, ctx) }
                } finally {
                    ctx.visitedTypeVars.remove(id)
                }
            }
            is Signature.BaseTypeSig -> Unit
        }
    }

    private fun walkClassTypeSig(
        sig: Signature.ClassTypeSig,
        label: String,
        ctx: WalkContext,
    ) {
        sig.outerType().ifPresent { outer -> walkGenericSignature(outer, "$label outer type", ctx) }
        internalClassNameOf(sig.classDesc())?.let { internal ->
            ctx.onType(internal, label)
            walkRecordComponents(internal, label, ctx)
        }
        sig.typeArgs().filterIsInstance<Signature.TypeArg.Bounded>().forEach { arg ->
            walkGenericSignature(arg.boundType(), label, ctx)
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
            "$label uses ${internal.replace('/', '.')} " +
                "(a live ${matched.substringAfterLast('/')} handle already opened outside the sandbox)",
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
