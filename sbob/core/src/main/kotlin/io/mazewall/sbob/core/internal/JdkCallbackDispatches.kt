package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import java.lang.classfile.CodeElement
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Resolves universal JDK callback dispatchers (`AccessController.doPrivileged*`, `Subject.doAs*`,
 * `Subject.callAs`, `Proxy.newProxyInstance`, `Thread`, `Executor*`, `ForkJoin*`,
 * `CompletableFuture`, `Timer`, `Runtime.addShutdownHook`, and `ScopedValue$Carrier`) so RTA
 * follows callbacks soundly without cross-polluting unrelated subtypes on inline constructions.
 */
internal object JdkCallbackDispatches {
    private const val LOOKBACK_LIMIT = 8
    private const val ACCESS_CONTROLLER = "java/security/AccessController"
    private const val SUBJECT = "javax/security/auth/Subject"
    private const val PRIVILEGED_ACTION = "java/security/PrivilegedAction"
    private const val PRIVILEGED_EXCEPTION_ACTION = "java/security/PrivilegedExceptionAction"
    private const val CALLABLE = "java/util/concurrent/Callable"
    private const val RUNNABLE = "java/lang/Runnable"
    private const val SUPPLIER = "java/util/function/Supplier"
    private const val THREAD = "java/lang/Thread"
    private const val THREAD_BUILDER = "java/lang/Thread\$Builder"
    private const val EXECUTOR = "java/util/concurrent/Executor"
    private const val EXECUTOR_SERVICE = "java/util/concurrent/ExecutorService"
    private const val SCHEDULED_EXECUTOR_SERVICE = "java/util/concurrent/ScheduledExecutorService"
    private const val FORK_JOIN_POOL = "java/util/concurrent/ForkJoinPool"
    private const val FORK_JOIN_TASK = "java/util/concurrent/ForkJoinTask"
    private const val RECURSIVE_ACTION = "java/util/concurrent/RecursiveAction"
    private const val RECURSIVE_TASK = "java/util/concurrent/RecursiveTask"
    private const val COMPLETABLE_FUTURE = "java/util/concurrent/CompletableFuture"
    private const val TIMER = "java/util/Timer"
    private const val TIMER_TASK = "java/util/TimerTask"
    private const val RUNTIME = "java/lang/Runtime"
    private const val SCOPED_VALUE_CARRIER = "java/lang/ScopedValue\$Carrier"
    private const val SCOPED_VALUE_CALLABLE_OP = "java/lang/ScopedValue\$CallableOp"
    private const val PROXY = "java/lang/reflect/Proxy"
    private const val INVOCATION_HANDLER = "java/lang/reflect/InvocationHandler"
    private const val OBJECT_RET_DESC = "()Ljava/lang/Object;"
    private const val VOID_DESC = "()V"
    private const val INVOCATION_HANDLER_DESC = "(Ljava/lang/Object;Ljava/lang/reflect/Method;[Ljava/lang/Object;)Ljava/lang/Object;"

    private val accessControllerMethods = setOf("doPrivileged", "doPrivilegedWithCombiner")
    private val subjectMethods = setOf("doAs", "doAsPrivileged", "callAs")
    private val executorSubmitMethods = setOf("submit", "invokeAll", "invokeAny")
    private val scheduledMethods = setOf("schedule", "scheduleAtFixedRate", "scheduleWithFixedDelay")
    private val forkJoinRunMethods = setOf("execute", "submit", "invoke")
    private val forkJoinTaskTriggerMethods = setOf("fork", "invoke", "invokeAll")
    private val forkJoinAdaptMethods = setOf("adapt", "adaptInterruptible")
    private val threadBuilderStartMethods = setOf("start", "unstarted")
    private val timerScheduleMethods = setOf("schedule", "scheduleAtFixedRate")

    private val runnableContract = CallbackContract(RUNNABLE, "run", VOID_DESC)
    private val callableContract = CallbackContract(CALLABLE, "call", OBJECT_RET_DESC)
    private val supplierContract = CallbackContract(SUPPLIER, "get", OBJECT_RET_DESC)
    private val threadContract = CallbackContract(THREAD, "run", VOID_DESC)
    private val timerTaskContract = CallbackContract(TIMER_TASK, "run", VOID_DESC)
    private val scopedCallableContract = CallbackContract(SCOPED_VALUE_CALLABLE_OP, "call", OBJECT_RET_DESC)
    private val invocationHandlerContract = CallbackContract(INVOCATION_HANDLER, "invoke", INVOCATION_HANDLER_DESC)
    private val forkJoinExecContract = CallbackContract(FORK_JOIN_TASK, "exec", "()Z")
    private val recursiveActionContract = CallbackContract(RECURSIVE_ACTION, "compute", VOID_DESC)
    private val recursiveTaskContract = CallbackContract(RECURSIVE_TASK, "compute", OBJECT_RET_DESC)

    sealed interface DispatchTarget {
        data class Exact(
            val method: MethodSignature,
        ) : DispatchTarget

        data class Virtual(
            val owner: String,
            val method: MethodSignature,
        ) : DispatchTarget
    }

    private data class CallbackContract(
        val iface: String,
        val methodName: String,
        val methodDesc: String,
    )

    fun resolve(
        callee: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        hierarchy: HierarchyIndex,
    ): DispatchTarget? = resolveAll(callee, elements, index, hierarchy).firstOrNull()

    fun resolveAll(
        callee: MethodSignature,
        elements: List<CodeElement>,
        index: Int,
        hierarchy: HierarchyIndex,
    ): List<DispatchTarget> {
        val contracts = matchContracts(callee, hierarchy)
        if (contracts.isEmpty()) return emptyList()
        return contracts.map { contract ->
            val exact =
                if (index >= 0 && index < elements.size) {
                    findExactInlineTarget(contract, elements, index, hierarchy)
                } else {
                    null
                }
            exact ?: DispatchTarget.Virtual(
                owner = contract.iface,
                method = MethodSignature(contract.iface, contract.methodName, contract.methodDesc),
            )
        }
    }

    private fun matchContracts(
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
    ): List<CallbackContract> =
        (
            matchPrivilegedOrProxy(callee)
                ?: matchThreadOrTimerOrScoped(callee, hierarchy)
                ?: matchExecutorOrAsync(callee, hierarchy)
        ).orEmpty()

    private fun matchPrivilegedOrProxy(callee: MethodSignature): List<CallbackContract>? {
        val exact = matchProxyOrRuntimeOrScoped(callee)
        if (exact != null) return exact
        val isPrivileged =
            (callee.owner == ACCESS_CONTROLLER && callee.name in accessControllerMethods) ||
                (callee.owner == SUBJECT && callee.name in subjectMethods)
        return if (!isPrivileged) {
            null
        } else {
            when {
                callee.descriptor.contains("L$PRIVILEGED_EXCEPTION_ACTION;") ->
                    listOf(CallbackContract(PRIVILEGED_EXCEPTION_ACTION, "run", OBJECT_RET_DESC))
                callee.descriptor.contains("L$PRIVILEGED_ACTION;") ->
                    listOf(CallbackContract(PRIVILEGED_ACTION, "run", OBJECT_RET_DESC))
                callee.descriptor.contains("L$CALLABLE;") -> listOf(callableContract)
                else -> emptyList()
            }
        }
    }

    private fun matchProxyOrRuntimeOrScoped(callee: MethodSignature): List<CallbackContract>? =
        when (callee.owner to callee.name) {
            PROXY to "newProxyInstance" -> listOf(invocationHandlerContract)
            RUNTIME to "addShutdownHook" -> listOf(threadContract)
            SCOPED_VALUE_CARRIER to "call" -> listOf(scopedCallableContract)
            SCOPED_VALUE_CARRIER to "run" -> listOf(runnableContract)
            else -> null
        }

    private fun matchThreadOrTimerOrScoped(
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
    ): List<CallbackContract>? {
        val supers = hierarchy.supertypesPlusSelf(callee.owner)
        return when {
            callee.owner == THREAD && callee.name == "<init>" && callee.descriptor.contains("L$RUNNABLE;") ->
                listOf(runnableContract)
            callee.owner == THREAD && callee.name == "startVirtualThread" -> listOf(runnableContract)
            THREAD in supers && callee.name == "start" && callee.descriptor == VOID_DESC -> listOf(threadContract)
            THREAD_BUILDER in supers && callee.name in threadBuilderStartMethods -> listOf(runnableContract)
            TIMER in supers && callee.name in timerScheduleMethods && callee.descriptor.contains("L$TIMER_TASK;") ->
                listOf(timerTaskContract)
            else -> null
        }
    }

    private fun matchExecutorOrAsync(
        callee: MethodSignature,
        hierarchy: HierarchyIndex,
    ): List<CallbackContract>? {
        val cfContract = matchCompletableFuture(callee)
        if (cfContract != null) return cfContract
        val supers = hierarchy.supertypesPlusSelf(callee.owner)
        return matchForkJoin(callee, supers) ?: matchExecutorService(callee, supers)
    }

    private fun matchCompletableFuture(callee: MethodSignature): List<CallbackContract>? =
        when (callee.owner to callee.name) {
            COMPLETABLE_FUTURE to "runAsync" -> listOf(runnableContract)
            COMPLETABLE_FUTURE to "supplyAsync" -> listOf(supplierContract)
            else -> null
        }

    private fun matchForkJoin(
        callee: MethodSignature,
        supers: Set<String>,
    ): List<CallbackContract>? =
        when {
            FORK_JOIN_POOL in supers && callee.name in forkJoinRunMethods -> matchForkJoinArg(callee.descriptor)
            FORK_JOIN_TASK in supers && callee.name in forkJoinTaskTriggerMethods ->
                listOf(forkJoinExecContract, recursiveActionContract, recursiveTaskContract)
            FORK_JOIN_TASK in supers && callee.name in forkJoinAdaptMethods -> matchRunnableOrCallable(callee.descriptor)
            else -> null
        }

    private fun matchExecutorService(
        callee: MethodSignature,
        supers: Set<String>,
    ): List<CallbackContract>? =
        when {
            SCHEDULED_EXECUTOR_SERVICE in supers && callee.name in scheduledMethods -> matchRunnableOrCallable(callee.descriptor)
            EXECUTOR_SERVICE in supers && callee.name in executorSubmitMethods ->
                matchRunnableOrCallable(callee.descriptor).ifEmpty { listOf(callableContract) }
            EXECUTOR in supers && callee.name == "execute" && callee.descriptor.contains("L$RUNNABLE;") ->
                listOf(runnableContract)
            else -> null
        }

    private fun matchForkJoinArg(descriptor: String): List<CallbackContract> =
        when {
            descriptor.contains("L$FORK_JOIN_TASK;") -> listOf(forkJoinExecContract, recursiveActionContract, recursiveTaskContract)
            else -> matchRunnableOrCallable(descriptor)
        }

    private fun matchRunnableOrCallable(descriptor: String): List<CallbackContract> =
        when {
            descriptor.contains("L$CALLABLE;") -> listOf(callableContract)
            descriptor.contains("L$RUNNABLE;") -> listOf(runnableContract)
            else -> emptyList()
        }

    private fun findExactInlineTarget(
        contract: CallbackContract,
        elements: List<CodeElement>,
        index: Int,
        hierarchy: HierarchyIndex,
    ): DispatchTarget.Exact? {
        if (contract.iface == FORK_JOIN_TASK || contract.iface == RECURSIVE_ACTION || contract.iface == RECURSIVE_TASK) {
            return null
        }
        val jumpTargets = BytecodeLookupShared.collectJumpTargets(elements)
        val prev = BytecodeLookupShared.prevRealInstruction(elements, index, jumpTargets)
        val directOwner = matchingInitOwner(prev, contract.iface, hierarchy)
        val constructedOwner =
            directOwner ?: findSingleInitOwnerInLookback(contract.iface, elements, index, jumpTargets, hierarchy)
        return constructedOwner
            ?.let { hierarchy.resolveMethodHierarchy(it, contract.methodName, contract.methodDesc) }
            ?.let { DispatchTarget.Exact(it) }
    }

    private fun findSingleInitOwnerInLookback(
        callbackIface: String,
        elements: List<CodeElement>,
        index: Int,
        jumpTargets: Set<java.lang.classfile.Label>,
        hierarchy: HierarchyIndex,
    ): String? {
        val candidates = LinkedHashSet<String>()
        var inspected = 0
        var idx = index - 1
        while (idx >= 0 && inspected < LOOKBACK_LIMIT) {
            val el = elements[idx]
            if (isControlOrStatementBoundary(el, jumpTargets)) {
                break
            }
            if (el !is PseudoInstruction) {
                inspected++
                val initOwner = matchingInitOwner(el, callbackIface, hierarchy)
                if (initOwner != null) {
                    candidates.add(initOwner)
                } else if (el is InvokeInstruction || el is InvokeDynamicInstruction) {
                    return null
                }
            }
            idx--
        }
        return candidates.singleOrNull()
    }

    private fun isControlOrStatementBoundary(
        el: CodeElement,
        jumpTargets: Set<java.lang.classfile.Label>,
    ): Boolean = (el is LabelTarget && el.label() in jumpTargets) || BytecodeLookupShared.isBaseStatementBoundary(el)

    private fun matchingInitOwner(
        el: CodeElement?,
        callbackIface: String,
        hierarchy: HierarchyIndex,
    ): String? {
        val invoke = el as? InvokeInstruction
        val owner =
            if (invoke != null && invoke.opcode().name == "INVOKESPECIAL" && invoke.name().stringValue() == "<init>") {
                invoke.owner().asInternalName()
            } else {
                null
            }
        return owner?.takeIf { callbackIface in hierarchy.supertypesPlusSelf(it) }
    }
}
