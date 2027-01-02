package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.CloseHygieneHint
import dev.mazewall.sbob.core.ConcurrencyHygieneTag
import dev.mazewall.sbob.core.ConcurrencyKind
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.TransactionKind
import dev.mazewall.sbob.core.TransactionRiskTag
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationValue
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.CodeElement
import java.lang.classfile.Instruction
import java.lang.classfile.MethodModel
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LineNumber
import java.lang.classfile.instruction.LoadInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.ReturnInstruction

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Single-pass fused `ClassModel` visitor invoked during Pass A RTA without retaining any
 * duplicate `Map<String, ClassModel>`.
 */
internal class ResilienceBytecodeScanner {
    internal data class TxMeta(
        val kind: TransactionKind,
        val readOnly: Boolean,
        val propagation: String?,
    )

    internal data class RawTransaction(
        val method: MethodSignature,
        val kind: TransactionKind,
        val readOnly: Boolean,
        val propagation: String?,
        val bypassTags: Set<TransactionRiskTag>,
        val selfInvocationTargets: Set<String>,
        val sameEffectiveAttributes: Boolean?,
    )

    internal data class RawConcurrency(
        val caller: MethodSignature,
        val callee: String,
        val bytecodeIndex: Int,
        val lineNumber: Int?,
        val kind: ConcurrencyKind,
        val hygieneTags: Set<ConcurrencyHygieneTag>,
    )

    internal data class RawResourceHint(
        val caller: MethodSignature,
        val callee: String,
        val bytecodeIndex: Int,
        val lineNumber: Int?,
        val closeHygiene: CloseHygieneHint,
    )

    internal val declarativeTransactions: MutableMap<MethodSignature, RawTransaction> = LinkedHashMap()
    internal val programmaticTransactions: MutableList<RawTransaction> = mutableListOf()
    internal val concurrencySites: MutableList<RawConcurrency> = mutableListOf()
    internal val resourceHints: MutableList<RawResourceHint> = mutableListOf()
    internal val asyncMethods: MutableSet<MethodSignature> = LinkedHashSet()
    internal val scheduledMethods: MutableSet<MethodSignature> = LinkedHashSet()
    internal val classTxMetaCache: MutableMap<String, TxMeta?> = HashMap()
    private val classMethodTxCache: MutableMap<String, Map<String, TxMeta>> = HashMap()

    fun reset() {
        declarativeTransactions.clear()
        programmaticTransactions.clear()
        concurrencySites.clear()
        resourceHints.clear()
        asyncMethods.clear()
        scheduledMethods.clear()
        classTxMetaCache.clear()
        classMethodTxCache.clear()
    }

    fun scanMethod(
        sig: MethodSignature,
        method: MethodModel,
        elements: List<CodeElement>,
        hierarchy: HierarchyIndex,
    ) {
        val methodAnnotations = collectAnnotations(method)
        val classModel = hierarchy.modelOf(sig.owner)
        val txMeta = resolveEffectiveTxMeta(sig, methodAnnotations, classModel, hierarchy)
        val isAsync = hasAnnotationOrMeta(methodAnnotations, ASYNC_DESCRIPTORS, hierarchy)
        val isScheduled = hasAnnotationOrMeta(methodAnnotations, SCHEDULED_DESCRIPTORS, hierarchy)

        if (isAsync) {
            asyncMethods.add(sig)
            concurrencySites.add(
                RawConcurrency(sig, "@Async", 0, null, ConcurrencyKind.SPRING_ASYNC, emptySet()),
            )
        }
        if (isScheduled) {
            scheduledMethods.add(sig)
            concurrencySites.add(
                RawConcurrency(sig, "@Scheduled", 0, null, ConcurrencyKind.SCHEDULED_TASK, emptySet()),
            )
        }

        val scanCtx = MethodScanContext(sig, method.flags().flagsMask(), elements, hierarchy, txMeta)
        val bodyFindings = scanMethodBody(scanCtx)

        if (sig.name != "<init>" && sig.name != "<clinit>") {
            recordTransactionFinding(sig, method.flags().flagsMask(), txMeta, bodyFindings)
        }
    }

    private fun recordTransactionFinding(
        sig: MethodSignature,
        flags: Int,
        txMeta: TxMeta?,
        bodyFindings: BodyFindings,
    ) {
        if (txMeta != null) {
            val bypassTags = LinkedHashSet<TransactionRiskTag>()
            if ((flags and (ClassFile.ACC_PRIVATE or ClassFile.ACC_FINAL)) != 0) {
                bypassTags.add(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_PRIVATE_OR_FINAL)
            }
            if ((flags and ClassFile.ACC_PUBLIC) == 0 && (flags and ClassFile.ACC_PRIVATE) == 0) {
                bypassTags.add(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_NON_PUBLIC)
            }
            if (bodyFindings.selfTargets.isNotEmpty()) {
                bypassTags.add(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_SELF_INVOCATION)
            }
            declarativeTransactions[sig] =
                RawTransaction(
                    method = sig,
                    kind = txMeta.kind,
                    readOnly = txMeta.readOnly,
                    propagation = txMeta.propagation,
                    bypassTags = bypassTags,
                    selfInvocationTargets = bodyFindings.selfTargets,
                    sameEffectiveAttributes = bodyFindings.sameEffectiveAttributes,
                )
        } else if (bodyFindings.selfTargets.isNotEmpty()) {
            declarativeTransactions[sig] =
                RawTransaction(
                    method = sig,
                    kind = bodyFindings.firstSelfTargetKind ?: TransactionKind.DECLARATIVE_SPRING,
                    readOnly = false,
                    propagation = null,
                    bypassTags = setOf(TransactionRiskTag.POTENTIAL_PROXY_BYPASS_SELF_INVOCATION),
                    selfInvocationTargets = bodyFindings.selfTargets,
                    sameEffectiveAttributes = bodyFindings.sameEffectiveAttributes,
                )
        }
    }

    private data class MethodScanContext(
        val sig: MethodSignature,
        val flags: Int,
        val elements: List<CodeElement>,
        val hierarchy: HierarchyIndex,
        val txMeta: TxMeta?,
    )

    private data class BodyFindings(
        val selfTargets: Set<String>,
        val sameEffectiveAttributes: Boolean?,
        val firstSelfTargetKind: TransactionKind?,
    )

    private class BodyScanState {
        val selfTargets: MutableSet<String> = sortedSetOf()
        var allSameAttrs: Boolean? = null
        var firstSelfTargetKind: TransactionKind? = null
        var hasLocalClose: Boolean = false
        var hasObjectReturn: Boolean = false
        var seesUnboundedQueue: Boolean = false
        var seesThreadStart: Boolean = false
        val pendingResources: MutableList<PendingResource> = mutableListOf()
        val pendingThreads: MutableList<PendingThread> = mutableListOf()
        var line: Int? = null
        var bci: Int = 0
        var prevOpcode: Opcode? = null
        var prevLoadSlot: Int = -1
    }

    private fun scanMethodBody(ctx: MethodScanContext): BodyFindings {
        val state = BodyScanState()
        for (el in ctx.elements) {
            stepBodyElement(ctx, el, state)
        }
        return finalizeBodyScan(ctx.sig, state)
    }

    private fun stepBodyElement(
        ctx: MethodScanContext,
        el: CodeElement,
        state: BodyScanState,
    ) {
        when (el) {
            is LineNumber -> state.line = el.line().takeIf { it > 0 }
            is NewObjectInstruction -> {
                if (el.className().asInternalName() in UNBOUNDED_QUEUE_CLASSES) state.seesUnboundedQueue = true
            }
            is ReturnInstruction -> {
                if (el.opcode() == Opcode.ARETURN) state.hasObjectReturn = true
            }
            is InvokeInstruction -> handleBodyInvoke(ctx, el, state)
            else -> Unit
        }
        if (el is Instruction) {
            state.prevOpcode = el.opcode()
            state.prevLoadSlot = if (el is LoadInstruction) el.slot() else -1
            state.bci += el.sizeInBytes()
        }
    }

    private fun handleBodyInvoke(
        ctx: MethodScanContext,
        el: InvokeInstruction,
        state: BodyScanState,
    ) {
        val owner = el.owner().asInternalName()
        val name = el.name().stringValue()
        val desc = el.typeSymbol().descriptorString()

        if (name == "close" && desc == "()V") state.hasLocalClose = true
        if (owner == "java/lang/Thread" && name == "start" && desc == "()V") state.seesThreadStart = true

        inspectProgrammaticTx(ctx.sig, owner, name, desc, state.prevOpcode)
        inspectConcurrencyInvoke(ctx.sig, owner, name, desc, state.bci, state.line, state.seesUnboundedQueue, state.pendingThreads)
        inspectResourceInvoke(owner, name, desc, state.bci, state.line, state.pendingResources)

        inspectSelfInvocation(ctx, el, state.prevOpcode, state.prevLoadSlot)?.let { match ->
            state.selfTargets.add(match.targetSig)
            if (state.firstSelfTargetKind == null) state.firstSelfTargetKind = match.targetKind
            state.allSameAttrs = state.allSameAttrs?.and(match.sameAttrs) ?: match.sameAttrs
        }
    }

    private fun finalizeBodyScan(
        sig: MethodSignature,
        state: BodyScanState,
    ): BodyFindings {
        if (state.seesThreadStart) {
            for (pt in state.pendingThreads) {
                concurrencySites.add(
                    RawConcurrency(
                        caller = sig,
                        callee = pt.callee,
                        bytecodeIndex = pt.bci,
                        lineNumber = pt.line,
                        kind = ConcurrencyKind.RAW_THREAD,
                        hygieneTags = setOf(ConcurrencyHygieneTag.DIRECT_THREAD_SPAWN, ConcurrencyHygieneTag.DAEMON_UNSET),
                    ),
                )
            }
        }
        val closeHygiene =
            when {
                state.hasObjectReturn -> CloseHygieneHint.RETURNED_TO_CALLER
                state.hasLocalClose -> CloseHygieneHint.TRY_WITH_RESOURCES_OR_LOCAL_CLOSE
                else -> CloseHygieneHint.NO_LOCAL_CLOSE_FOUND
            }
        for (res in state.pendingResources) {
            resourceHints.add(RawResourceHint(sig, res.callee, res.bci, res.line, closeHygiene))
        }
        return BodyFindings(state.selfTargets, state.allSameAttrs, state.firstSelfTargetKind)
    }

    private data class PendingResource(
        val callee: String,
        val bci: Int,
        val line: Int?,
    )

    private data class PendingThread(
        val callee: String,
        val bci: Int,
        val line: Int?,
    )

    private data class SelfInvocationMatch(
        val targetSig: String,
        val sameAttrs: Boolean,
        val targetKind: TransactionKind,
    )

    private fun inspectSelfInvocation(
        ctx: MethodScanContext,
        el: InvokeInstruction,
        prevOpcode: Opcode?,
        prevLoadSlot: Int,
    ): SelfInvocationMatch? {
        val isStatic = (ctx.flags and ClassFile.ACC_STATIC) != 0
        val isSelfReceiver = !isStatic && prevOpcode == Opcode.ALOAD_0 && prevLoadSlot == 0
        val isVirtualDispatch = el.opcode() == Opcode.INVOKEVIRTUAL || el.opcode() == Opcode.INVOKEINTERFACE
        val calleeOwner = el.owner().asInternalName()
        if (!isSelfReceiver || !isVirtualDispatch || calleeOwner != ctx.sig.owner) return null

        val calleeSig = MethodSignature(calleeOwner, el.name().stringValue(), el.typeSymbol().descriptorString())
        val calleeTx = resolveDeclaredMethodTx(calleeSig, ctx.hierarchy) ?: return null
        val sameAttrs =
            ctx.txMeta != null &&
                ctx.txMeta.readOnly == calleeTx.readOnly &&
                ctx.txMeta.propagation == calleeTx.propagation
        return SelfInvocationMatch(calleeSig.toString(), sameAttrs, calleeTx.kind)
    }

    private fun inspectProgrammaticTx(
        caller: MethodSignature,
        owner: String,
        name: String,
        desc: String,
        prevOpcode: Opcode?,
    ) {
        val kind = classifyProgrammaticTx(owner, name, desc, prevOpcode) ?: return
        programmaticTransactions.add(
            RawTransaction(
                method = caller,
                kind = kind,
                readOnly = false,
                propagation = null,
                bypassTags = emptySet(),
                selfInvocationTargets = emptySet(),
                sameEffectiveAttributes = null,
            ),
        )
    }

    private fun classifyProgrammaticTx(
        owner: String,
        name: String,
        desc: String,
        prevOpcode: Opcode?,
    ): TransactionKind? =
        when (owner) {
            SPRING_TX_OPERATIONS, SPRING_TX_TEMPLATE ->
                TransactionKind.PROGRAMMATIC_TEMPLATE.takeIf { name.startsWith("execute") }
            SPRING_REACTIVE_TX_OP ->
                TransactionKind.PROGRAMMATIC_REACTIVE.takeIf { name == "transactional" || name == "execute" }
            "java/sql/Connection" ->
                TransactionKind.PROGRAMMATIC_JDBC_MANUAL.takeIf {
                    name == "setAutoCommit" && desc == "(Z)V" && prevOpcode == Opcode.ICONST_0
                }
            "io/r2dbc/spi/Connection" ->
                TransactionKind.PROGRAMMATIC_R2DBC.takeIf { name == "beginTransaction" }
            "jakarta/persistence/EntityTransaction", "javax/persistence/EntityTransaction" ->
                TransactionKind.PROGRAMMATIC_JPA.takeIf { name == "begin" }
            else -> null
        }

    private fun inspectConcurrencyInvoke(
        caller: MethodSignature,
        owner: String,
        name: String,
        desc: String,
        bci: Int,
        line: Int?,
        seesUnboundedQueue: Boolean,
        pendingThreads: MutableList<PendingThread>,
    ) {
        if (owner == "java/lang/Thread" && name == "<init>") {
            pendingThreads.add(PendingThread("$owner#$name$desc", bci, line))
            return
        }
        val classified = classifyConcurrencyInvoke(owner, name, desc, seesUnboundedQueue) ?: return
        concurrencySites.add(
            RawConcurrency(
                caller = caller,
                callee = "$owner#$name$desc",
                bytecodeIndex = bci,
                lineNumber = line,
                kind = classified.first,
                hygieneTags = classified.second,
            ),
        )
    }

    private fun classifyConcurrencyInvoke(
        owner: String,
        name: String,
        desc: String,
        seesUnboundedQueue: Boolean,
    ): Pair<ConcurrencyKind, Set<ConcurrencyHygieneTag>>? =
        when (owner) {
            "java/lang/Thread" -> classifyThreadFactory(name)
            "java/util/concurrent/Executors" ->
                EXECUTOR_FACTORY_TAGS[name]?.let { baseTags ->
                    val tags =
                        if (desc.contains("Ljava/util/concurrent/ThreadFactory;")) {
                            baseTags - ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING
                        } else {
                            baseTags
                        }
                    ConcurrencyKind.EXECUTOR_FACTORY to tags
                }
            "java/util/concurrent/ThreadPoolExecutor" ->
                classifyThreadPoolExecutor(name, desc, seesUnboundedQueue)
            "java/util/concurrent/ScheduledThreadPoolExecutor" ->
                (ConcurrencyKind.SCHEDULED_EXECUTOR to setOf(ConcurrencyHygieneTag.UNBOUNDED_QUEUE)).takeIf { name == "<init>" }
            "java/util/concurrent/ForkJoinPool" ->
                (ConcurrencyKind.FORK_JOIN_POOL to emptySet<ConcurrencyHygieneTag>()).takeIf { name == "<init>" }
            "java/util/concurrent/CompletableFuture" ->
                (ConcurrencyKind.COMPLETABLE_FUTURE_ASYNC to emptySet<ConcurrencyHygieneTag>()).takeIf {
                    name == "supplyAsync" || name == "runAsync"
                }
            else -> null
        }

    private fun classifyThreadFactory(name: String): Pair<ConcurrencyKind, Set<ConcurrencyHygieneTag>>? =
        when (name) {
            "ofPlatform" -> ConcurrencyKind.THREAD_BUILDER_PLATFORM to setOf(ConcurrencyHygieneTag.DIRECT_THREAD_SPAWN)
            "ofVirtual", "startVirtualThread" -> ConcurrencyKind.THREAD_BUILDER_VIRTUAL to emptySet()
            else -> null
        }

    private fun classifyThreadPoolExecutor(
        name: String,
        desc: String,
        seesUnboundedQueue: Boolean,
    ): Pair<ConcurrencyKind, Set<ConcurrencyHygieneTag>>? {
        if (name != "<init>") return null
        val tags =
            buildSet {
                if (seesUnboundedQueue) add(ConcurrencyHygieneTag.UNBOUNDED_QUEUE)
                if (!desc.contains("ThreadFactory")) add(ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING)
            }
        return ConcurrencyKind.THREAD_POOL_EXECUTOR to tags
    }

    private fun inspectResourceInvoke(
        owner: String,
        name: String,
        desc: String,
        bci: Int,
        line: Int?,
        pendingResources: MutableList<PendingResource>,
    ) {
        if (isResourceOpenCall(owner, name)) {
            pendingResources.add(PendingResource("$owner#$name$desc", bci, line))
        }
    }

    private fun isResourceOpenCall(
        owner: String,
        name: String,
    ): Boolean =
        when {
            name == "<init>" && owner in RESOURCE_CONSTRUCTOR_OWNERS -> true
            owner == "java/nio/file/Files" && name in FILES_RESOURCE_METHODS -> true
            owner == "javax/sql/DataSource" && name == "getConnection" -> true
            owner == "java/sql/DriverManager" && name == "getConnection" -> true
            owner == "java/nio/channels/FileChannel" && name == "open" -> true
            owner == "java/nio/channels/SocketChannel" && name == "open" -> true
            else -> false
        }

    private fun resolveEffectiveTxMeta(
        sig: MethodSignature,
        methodAnnotations: List<Annotation>,
        classModel: ClassModel?,
        hierarchy: HierarchyIndex,
    ): TxMeta? {
        extractTxMetaFromAnnotations(methodAnnotations, hierarchy)?.let { return it }
        if (classModel != null) {
            resolveClassTxMeta(sig.owner, hierarchy)?.let { return it }
        }
        return resolveInheritedMethodTx(sig, hierarchy)
    }

    private fun resolveDeclaredMethodTx(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): TxMeta? {
        val byMethod =
            classMethodTxCache.getOrPut(sig.owner) {
                val model = hierarchy.modelOf(sig.owner) ?: return@getOrPut emptyMap()
                val map = HashMap<String, TxMeta>()
                val classTx = resolveClassTxMeta(sig.owner, hierarchy)
                for (m in model.methods()) {
                    val key = "${m.methodName().stringValue()}${m.methodType().stringValue()}"
                    val meta = extractTxMetaFromAnnotations(collectAnnotations(m), hierarchy) ?: classTx
                    if (meta != null) map[key] = meta
                }
                map
            }
        return byMethod["${sig.name}${sig.descriptor}"]
    }

    private fun resolveClassTxMeta(
        internalName: String,
        hierarchy: HierarchyIndex,
    ): TxMeta? =
        classTxMetaCache.getOrPut(internalName) {
            val model = hierarchy.modelOf(internalName) ?: return@getOrPut null
            extractTxMetaFromAnnotations(collectAnnotations(model), hierarchy)
        }

    private fun resolveInheritedMethodTx(
        sig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): TxMeta? {
        for (superType in hierarchy.supertypesPlusSelf(sig.owner)) {
            if (superType == sig.owner) continue
            val superModel = hierarchy.modelOf(superType) ?: continue
            val match =
                superModel.methods().firstOrNull {
                    it.methodName().stringValue() == sig.name && it.methodType().stringValue() == sig.descriptor
                }
            if (match != null) {
                extractTxMetaFromAnnotations(collectAnnotations(match), hierarchy)?.let { return it }
            }
            resolveClassTxMeta(superType, hierarchy)?.let { return it }
        }
        return null
    }

    private fun extractTxMetaFromAnnotations(
        annotations: List<Annotation>,
        hierarchy: HierarchyIndex,
    ): TxMeta? {
        for (ann in annotations) {
            val desc = ann.className().stringValue()
            val kind = TX_DESCRIPTORS[desc]
            if (kind != null) {
                return parseTxAnnotation(ann, kind)
            }
            val metaInternal = desc.removePrefix("L").removeSuffix(";")
            val metaModel = hierarchy.modelOf(metaInternal) ?: continue
            for (metaAnn in collectAnnotations(metaModel)) {
                val metaKind = TX_DESCRIPTORS[metaAnn.className().stringValue()]
                if (metaKind != null) {
                    return parseTxAnnotation(metaAnn, metaKind)
                }
            }
        }
        return null
    }

    private fun parseTxAnnotation(
        ann: Annotation,
        kind: TransactionKind,
    ): TxMeta {
        var readOnly = false
        var propagation: String? = null
        for (pair in ann.elements()) {
            when (pair.name().stringValue()) {
                "readOnly" -> readOnly = (pair.value() as? AnnotationValue.OfBoolean)?.booleanValue() ?: false
                "propagation", "value" -> {
                    val enumVal = pair.value() as? AnnotationValue.OfEnum
                    if (enumVal != null) propagation = enumVal.constantName().stringValue()
                }
            }
        }
        return TxMeta(kind, readOnly, propagation)
    }

    private fun hasAnnotationOrMeta(
        annotations: List<Annotation>,
        targetDescriptors: Set<String>,
        hierarchy: HierarchyIndex,
    ): Boolean {
        for (ann in annotations) {
            val desc = ann.className().stringValue()
            if (desc in targetDescriptors) return true
            val metaInternal = desc.removePrefix("L").removeSuffix(";")
            val metaModel = hierarchy.modelOf(metaInternal) ?: continue
            if (collectAnnotations(metaModel).any { it.className().stringValue() in targetDescriptors }) {
                return true
            }
        }
        return false
    }

    private fun collectAnnotations(model: ClassModel): List<Annotation> =
        buildList {
            model.findAttribute(Attributes.runtimeVisibleAnnotations()).ifPresent { addAll(it.annotations()) }
            model.findAttribute(Attributes.runtimeInvisibleAnnotations()).ifPresent { addAll(it.annotations()) }
        }

    private fun collectAnnotations(method: MethodModel): List<Annotation> =
        buildList {
            method.findAttribute(Attributes.runtimeVisibleAnnotations()).ifPresent { addAll(it.annotations()) }
            method.findAttribute(Attributes.runtimeInvisibleAnnotations()).ifPresent { addAll(it.annotations()) }
        }

    private companion object {
        const val SPRING_TX_OPERATIONS = "org/springframework/transaction/support/TransactionOperations"
        const val SPRING_TX_TEMPLATE = "org/springframework/transaction/support/TransactionTemplate"
        const val SPRING_REACTIVE_TX_OP = "org/springframework/transaction/reactive/TransactionalOperator"

        val TX_DESCRIPTORS: Map<String, TransactionKind> =
            mapOf(
                "Lorg/springframework/transaction/annotation/Transactional;" to TransactionKind.DECLARATIVE_SPRING,
                "Ljakarta/transaction/Transactional;" to TransactionKind.DECLARATIVE_JAKARTA,
                "Ljavax/transaction/Transactional;" to TransactionKind.DECLARATIVE_JAVAX,
                "Lio/micronaut/transaction/annotation/Transactional;" to TransactionKind.DECLARATIVE_MICRONAUT,
            )

        val ASYNC_DESCRIPTORS: Set<String> =
            setOf(
                "Lorg/springframework/scheduling/annotation/Async;",
                "Ljakarta/ejb/Asynchronous;",
            )

        val SCHEDULED_DESCRIPTORS: Set<String> =
            setOf(
                "Lorg/springframework/scheduling/annotation/Scheduled;",
                "Lorg/springframework/scheduling/annotation/Schedules;",
            )

        val EXECUTOR_FACTORY_TAGS: Map<String, Set<ConcurrencyHygieneTag>> =
            mapOf(
                "newCachedThreadPool" to setOf(ConcurrencyHygieneTag.UNBOUNDED_EXECUTOR, ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING),
                "newFixedThreadPool" to setOf(ConcurrencyHygieneTag.UNBOUNDED_QUEUE, ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING),
                "newSingleThreadExecutor" to setOf(ConcurrencyHygieneTag.UNBOUNDED_QUEUE, ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING),
                "newScheduledThreadPool" to setOf(ConcurrencyHygieneTag.UNBOUNDED_QUEUE, ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING),
                "newSingleThreadScheduledExecutor" to
                    setOf(ConcurrencyHygieneTag.UNBOUNDED_QUEUE, ConcurrencyHygieneTag.NAMED_THREAD_FACTORY_MISSING),
                "newWorkStealingPool" to emptySet(),
                "newVirtualThreadPerTaskExecutor" to emptySet(),
                "newThreadPerTaskExecutor" to emptySet(),
            )

        val UNBOUNDED_QUEUE_CLASSES: Set<String> =
            setOf(
                "java/util/concurrent/LinkedBlockingQueue",
                "java/util/concurrent/PriorityBlockingQueue",
                "java/util/concurrent/ConcurrentLinkedQueue",
            )

        val RESOURCE_CONSTRUCTOR_OWNERS: Set<String> =
            setOf(
                "java/io/FileInputStream",
                "java/io/FileOutputStream",
                "java/io/RandomAccessFile",
                "java/net/Socket",
                "java/net/ServerSocket",
            )

        val FILES_RESOURCE_METHODS: Set<String> =
            setOf("newInputStream", "newOutputStream", "newByteChannel", "newBufferedReader", "newBufferedWriter", "lines", "list", "walk", "find")
    }
}
