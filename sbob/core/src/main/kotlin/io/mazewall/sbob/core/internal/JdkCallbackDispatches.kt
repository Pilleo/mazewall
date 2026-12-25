package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import java.lang.classfile.CodeElement
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Resolves universal JDK privileged/subject callback dispatchers (`AccessController.doPrivileged*`,
 * `Subject.doAs*`, `Subject.callAs`) so RTA follows `PrivilegedAction.run`,
 * `PrivilegedExceptionAction.run`, and `Callable.call` without cross-polluting unrelated subtypes
 * on inline anonymous-class constructions.
 */
internal object JdkCallbackDispatches {
    private const val LOOKBACK_LIMIT = 8
    private const val ACCESS_CONTROLLER = "java/security/AccessController"
    private const val SUBJECT = "javax/security/auth/Subject"
    private const val PRIVILEGED_ACTION = "java/security/PrivilegedAction"
    private const val PRIVILEGED_EXCEPTION_ACTION = "java/security/PrivilegedExceptionAction"
    private const val CALLABLE = "java/util/concurrent/Callable"
    private const val OBJECT_RET_DESC = "()Ljava/lang/Object;"

    private val accessControllerMethods = setOf("doPrivileged", "doPrivilegedWithCombiner")
    private val subjectMethods = setOf("doAs", "doAsPrivileged", "callAs")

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
    ): DispatchTarget? {
        val contract = matchContract(callee) ?: return null
        val exact = findExactInlineTarget(contract, elements, index, hierarchy)
        return exact
            ?: DispatchTarget.Virtual(
                owner = contract.iface,
                method = MethodSignature(contract.iface, contract.methodName, contract.methodDesc),
            )
    }

    private fun matchContract(callee: MethodSignature): CallbackContract? {
        val isDispatcher =
            (callee.owner == ACCESS_CONTROLLER && callee.name in accessControllerMethods) ||
                (callee.owner == SUBJECT && callee.name in subjectMethods)
        return if (!isDispatcher) {
            null
        } else {
            when {
                callee.descriptor.contains("L$PRIVILEGED_EXCEPTION_ACTION;") ->
                    CallbackContract(PRIVILEGED_EXCEPTION_ACTION, "run", OBJECT_RET_DESC)
                callee.descriptor.contains("L$PRIVILEGED_ACTION;") ->
                    CallbackContract(PRIVILEGED_ACTION, "run", OBJECT_RET_DESC)
                callee.descriptor.contains("L$CALLABLE;") ->
                    CallbackContract(CALLABLE, "call", OBJECT_RET_DESC)
                else -> null
            }
        }
    }

    private fun findExactInlineTarget(
        contract: CallbackContract,
        elements: List<CodeElement>,
        index: Int,
        hierarchy: HierarchyIndex,
    ): DispatchTarget.Exact? {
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
            if (isControlBoundary(el, jumpTargets)) {
                break
            }
            if (el !is PseudoInstruction) {
                inspected++
                matchingInitOwner(el, callbackIface, hierarchy)?.let(candidates::add)
            }
            idx--
        }
        return candidates.singleOrNull()
    }

    private fun isControlBoundary(
        el: CodeElement,
        jumpTargets: Set<java.lang.classfile.Label>,
    ): Boolean =
        (el is LabelTarget && el.label() in jumpTargets) ||
            el is BranchInstruction ||
            el is TableSwitchInstruction ||
            el is LookupSwitchInstruction ||
            el is ReturnInstruction ||
            el is ThrowInstruction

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
