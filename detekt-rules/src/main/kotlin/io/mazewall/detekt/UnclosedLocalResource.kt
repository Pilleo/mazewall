package io.mazewall.detekt

import com.intellij.psi.PsiElement
import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.expressions.expressionType
import org.jetbrains.kotlin.analysis.api.expressions.returnType
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.isSubtypeOf
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.analysis.api.types.withNullability
import org.jetbrains.kotlin.name.ClassId
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDeclarationWithBody
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtIfExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtParenthesizedExpression
import org.jetbrains.kotlin.psi.KtPostfixExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtQualifiedExpression
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtSafeQualifiedExpression
import org.jetbrains.kotlin.psi.KtThisExpression
import org.jetbrains.kotlin.psi.KtTryExpression
import org.jetbrains.kotlin.psi.KtValueArgument
import org.jetbrains.kotlin.psi.KtWhenExpression
import org.jetbrains.kotlin.psi.psiUtil.collectDescendantsOfType
import org.jetbrains.kotlin.psi.psiUtil.getStrictParentOfType

/**
 * Flags locally acquired [AutoCloseable] resources that are neither closed via `.use {}` / `.useLines {}` / `close()`,
 * nor returned, stored in a non-local owner, nor wrapped in another [AutoCloseable].
 *
 * Also flags chained temporary calls such as `Files.newInputStream(path).readAllBytes()` or `Files.list(dir).toList()`
 * where the acquired resource is discarded without closing.
 */
class UnclosedLocalResource(
    config: Config,
) : Rule(
        config,
        "Locally acquired AutoCloseable resources must be closed via '.use {}' / 'close()' or explicitly transferred to an owner.",
    ),
    RequiresAnalysisApi {
    @Configuration("Fully qualified class names of AutoCloseable types that do not hold OS/native resources.")
    private val ignoreClasses: List<String> by config(DEFAULT_IGNORED_CLASSES)

    override fun visitProperty(property: KtProperty) {
        super.visitProperty(property)
        if (!property.isLocal) return
        val name = property.name ?: return
        val initializer = property.initializer ?: return
        if (!isAcquiringExpression(initializer)) return

        val typeName =
            analyze(property) {
                val type = property.returnType.withNullability(isMarkedNullable = false)
                if (!isTrackedResourceType(type, initializer, { it.isSubtypeOf(AUTO_CLOSEABLE_CLASS_ID) }, { it.isSubtypeOf(BASE_STREAM_CLASS_ID) }, { it.symbol })) {
                    return@analyze null
                }
                typeDisplayName(type) { it.symbol }
            } ?: return

        val block = property.parent as? KtBlockExpression ?: return
        val statementsAfter = block.statements.dropWhile { it !== property }.drop(1)
        if (statementsAfter.isEmpty() || !isSafelyHandled(name, statementsAfter)) {
            report(
                Finding(
                    Entity.atName(property),
                    "Local AutoCloseable '$name' ($typeName) is never closed via '.use {}', 'close()', returned, or transferred.",
                ),
            )
        }
    }

    override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
        super.visitDotQualifiedExpression(expression)
        checkChainedTemporary(expression)
    }

    override fun visitSafeQualifiedExpression(expression: KtSafeQualifiedExpression) {
        super.visitSafeQualifiedExpression(expression)
        checkChainedTemporary(expression)
    }

    private fun checkChainedTemporary(expression: KtQualifiedExpression) {
        val receiver = unwrapPassive(expression.receiverExpression)
        if (!isAcquiringExpression(receiver)) return
        val selectorCall = expression.selectorExpression as? KtCallExpression
        val selectorName = selectorCall?.calleeExpression?.text ?: expression.selectorExpression?.text
        if (selectorName in SAFE_CHAIN_METHODS) return

        // For scope functions, only treat as safe when the lambda explicitly closes or uses `it`/`this`.
        if (selectorName in SCOPE_FUNCTIONS && selectorCall != null && scopeLambdaClosesReceiver(selectorCall, selectorName)) {
            return
        }

        val receiverTypeName =
            analyze(expression) {
                val receiverType = receiver.expressionType?.withNullability(isMarkedNullable = false) ?: return@analyze null
                if (!isTrackedResourceType(receiverType, receiver, { it.isSubtypeOf(AUTO_CLOSEABLE_CLASS_ID) }, { it.isSubtypeOf(BASE_STREAM_CLASS_ID) }, { it.symbol })) {
                    return@analyze null
                }
                val outerType = expression.expressionType
                // If the chained result is still an AutoCloseable (e.g. Files.list(dir).filter { ... }),
                // defer reporting to the enclosing chain or variable declaration.
                if (outerType != null && outerType.withNullability(isMarkedNullable = false).isSubtypeOf(AUTO_CLOSEABLE_CLASS_ID)) {
                    val parent = expression.parent
                    if (parent is KtQualifiedExpression && parent.receiverExpression === expression) return@analyze null
                    if (parent is KtProperty && parent.isLocal) return@analyze null
                    if (parent is KtReturnExpression || isTransferredResult(expression)) return@analyze null
                }
                typeDisplayName(receiverType) { it.symbol }
            } ?: return

        report(
            Finding(
                Entity.from(expression),
                "Temporary AutoCloseable ($receiverTypeName) is consumed without '.use {}' or 'close()'.",
            ),
        )
    }

    private fun isTrackedResourceType(
        nonNullType: KaType,
        initializer: KtExpression,
        isAutoCloseable: (KaType) -> Boolean,
        isBaseStream: (KaType) -> Boolean,
        resolveSymbol: (KaType) -> Any?,
    ): Boolean {
        if (!isAutoCloseable(nonNullType)) return false
        val fqName = (resolveSymbol(nonNullType) as? KaNamedClassSymbol)?.classId?.asFqNameString() ?: return false
        if (fqName in ignoreClasses) return false
        if (isBaseStream(nonNullType)) {
            return isFilesStreamFactory(initializer)
        }
        return true
    }

    private fun typeDisplayName(
        nonNullType: KaType,
        resolveSymbol: (KaType) -> Any?,
    ): String = (resolveSymbol(nonNullType) as? KaNamedClassSymbol)?.name?.asString() ?: "AutoCloseable"

    private fun isFilesStreamFactory(expr: KtExpression): Boolean {
        val unwrapped = unwrapPassive(expr)
        return when (unwrapped) {
            is KtQualifiedExpression -> {
                val receiverText = unwrapped.receiverExpression.text
                val methodName = (unwrapped.selectorExpression as? KtCallExpression)?.calleeExpression?.text
                (receiverText == "Files" || receiverText == "java.nio.file.Files") && methodName in FILES_STREAM_METHODS
            }
            else -> false
        }
    }

    private fun isAcquiringExpression(expr: KtExpression): Boolean {
        val unwrapped = unwrapPassive(expr)
        return when (unwrapped) {
            is KtCallExpression -> {
                val callee = unwrapped.calleeExpression?.text ?: return false
                callee !in NON_ACQUIRING_CALLS
            }
            is KtDotQualifiedExpression -> {
                val call = unwrapped.selectorExpression as? KtCallExpression ?: return false
                val callee = call.calleeExpression?.text ?: return false
                callee !in NON_ACQUIRING_CALLS
            }
            is KtSafeQualifiedExpression -> {
                val call = unwrapped.selectorExpression as? KtCallExpression ?: return false
                val callee = call.calleeExpression?.text ?: return false
                callee !in NON_ACQUIRING_CALLS
            }
            is KtIfExpression -> {
                val thenExpr = unwrapped.then
                val elseExpr = unwrapped.`else`
                (thenExpr != null && isAcquiringExpression(thenExpr)) || (elseExpr != null && isAcquiringExpression(elseExpr))
            }
            is KtWhenExpression -> unwrapped.entries.any { entry -> entry.expression?.let(::isAcquiringExpression) == true }
            is KtBlockExpression -> unwrapped.statements.lastOrNull()?.let { isAcquiringExpression(it) } == true
            else -> false
        }
    }

    private fun unwrapPassive(expr: KtExpression): KtExpression {
        var current = expr
        while (true) {
            current =
                when {
                    current is KtParenthesizedExpression && current.expression != null -> current.expression!!
                    current is KtPostfixExpression && current.operationReference.text == "!!" && current.baseExpression != null -> current.baseExpression!!
                    current is KtBinaryExpression && current.operationReference.text == "?:" && current.left != null -> current.left!!
                    current is KtCallExpression && current.calleeExpression?.text in PASS_THROUGH_CALLS -> {
                        val firstArg = current.valueArguments.firstOrNull()?.getArgumentExpression() ?: return current
                        firstArg
                    }
                    else -> return current
                }
        }
    }

    private fun isSafelyHandled(
        name: String,
        statementsAfter: List<KtExpression>,
    ): Boolean = isSafelyHandled(name, statementsAfter, visitedAliases = mutableSetOf(name))

    private fun isSafelyHandled(
        name: String,
        statementsAfter: List<KtExpression>,
        visitedAliases: MutableSet<String>,
    ): Boolean {
        for (stmt in statementsAfter) {
            val refs = stmt.collectDescendantsOfType<KtNameReferenceExpression> { it.getReferencedName() == name }
            for (ref in refs) {
                if (isReferenceSafe(ref, stmt, visitedAliases)) return true
            }
        }
        return false
    }

    private fun isReferenceSafe(
        ref: KtNameReferenceExpression,
        containingStmt: KtExpression,
        visitedAliases: MutableSet<String>,
    ): Boolean {
        val parent = ref.parent
        // 1. Direct receiver of close / use / useLines
        if (parent is KtQualifiedExpression && parent.receiverExpression === ref) {
            val method = (parent.selectorExpression as? KtCallExpression)?.calleeExpression?.text
            if (method in SAFE_CHAIN_METHODS) return true
            if (method in SCOPE_FUNCTIONS) {
                val call = parent.selectorExpression as? KtCallExpression
                if (call != null && scopeLambdaClosesReceiver(call, method)) return true
            }
        }
        // 2. Passed as argument to a close/ownership-transfer/AutoCloseable-wrapping call
        val valueArg = ref.getStrictParentOfType<KtValueArgument>()
        if (valueArg != null && isInsideArgumentExpression(ref, valueArg)) {
            val call = valueArg.getStrictParentOfType<KtCallExpression>()
            if (call != null && isOwnershipConsumingCall(call)) return true
        }
        // 3. Returned directly or wrapped in a returned expression
        if (isReturnedExpression(ref)) return true
        // 4. Assigned to a non-local target or tracked local alias
        val assign = ref.getStrictParentOfType<KtBinaryExpression>()
        if (assign != null && assign.operationReference.text == "=" && assign.right?.let { isAncestorOrSame(it, ref) } == true) {
            val left = assign.left
            if (left is KtNameReferenceExpression) {
                val targetName = left.getReferencedName()
                if (isLocalVariableName(targetName, containingStmt)) {
                    if (visitedAliases.add(targetName)) {
                        val enclosingBlock = assign.getStrictParentOfType<KtBlockExpression>()
                        val after = enclosingBlock
                            ?.statements
                            ?.dropWhile { !isAncestorOrSame(it, assign) }
                            ?.drop(1)
                            .orEmpty()
                        if (isSafelyHandled(targetName, after, visitedAliases)) return true
                    }
                } else {
                    return true
                }
            } else {
                // Field/property/array/map slot assignment (e.g. this.x = s, map[k] = s)
                return true
            }
        }
        // 5. Initializer of another local variable that handles it
        val prop = ref.getStrictParentOfType<KtProperty>()
        if (prop != null && prop.isLocal && prop.initializer?.let { isAncestorOrSame(it, ref) } == true) {
            val targetName = prop.name
            if (targetName != null && visitedAliases.add(targetName)) {
                val block = prop.parent as? KtBlockExpression
                val after = block
                    ?.statements
                    ?.dropWhile { it !== prop }
                    ?.drop(1)
                    .orEmpty()
                if (isSafelyHandled(targetName, after, visitedAliases)) return true
            }
        }
        // 6. Final expression of a lambda/function/branch whose value escapes
        if (isTransferredResult(ref)) return true
        return false
    }

    private fun isInsideArgumentExpression(
        ref: KtNameReferenceExpression,
        arg: KtValueArgument,
    ): Boolean {
        val argExpr = arg.getArgumentExpression() ?: return false
        return isAncestorOrSame(argExpr, ref)
    }

    private fun isOwnershipConsumingCall(call: KtCallExpression): Boolean {
        val name = call.calleeExpression?.text ?: return false
        val lower = name.lowercase()
        if (OWNERSHIP_PREFIXES.any(lower::startsWith) || name in COLLECTION_ADD_METHODS) return true
        return analyze(call) {
            val type = call.expressionType ?: return@analyze false
            type.withNullability(isMarkedNullable = false).isSubtypeOf(AUTO_CLOSEABLE_CLASS_ID)
        }
    }

    private fun isReturnedExpression(expr: KtExpression): Boolean {
        var current: KtExpression? = expr
        while (current != null) {
            val parent = current.parent
            if (parent is KtReturnExpression) return true
            if (parent is KtIfExpression && (parent.then === current || parent.`else` === current)) {
                current = parent
            } else if (parent is KtWhenExpression) {
                current = parent
            } else if (parent is KtTryExpression) {
                current = parent
            } else if (parent is KtBlockExpression && parent.statements.lastOrNull() === current) {
                current = parent.parent as? KtExpression
            } else if (parent is KtValueArgument || parent is KtCallExpression) {
                current = parent as? KtExpression
            } else {
                break
            }
        }
        return false
    }

    private fun isTransferredResult(expr: KtExpression): Boolean {
        var current: KtExpression? = expr
        while (current != null) {
            val parent = current.parent
            when {
                parent is KtBlockExpression && parent.statements.lastOrNull() === current -> {
                    val grandParent = parent.parent
                    if (grandParent is KtLambdaExpression) {
                        current = grandParent
                    } else if (grandParent is KtNamedFunction && grandParent.bodyBlockExpression === parent) {
                        return false
                    } else {
                        current = grandParent as? KtExpression
                    }
                }
                parent is KtDeclarationWithBody && parent.bodyExpression === current -> return true
                parent is KtReturnExpression -> return true
                parent is KtLambdaExpression -> return true
                parent is KtIfExpression || parent is KtWhenExpression || parent is KtTryExpression -> current = parent as KtExpression
                parent is KtBinaryExpression && parent.operationReference.text == "=" && parent.right === current -> return true
                else -> return false
            }
        }
        return false
    }

    private fun scopeLambdaClosesReceiver(
        call: KtCallExpression,
        scopeFn: String?,
    ): Boolean {
        val lambda = call.lambdaArguments.firstOrNull()?.getLambdaExpression() ?: return false
        val body = lambda.bodyExpression ?: return false
        val paramName =
            when (scopeFn) {
                "apply", "run" -> "this"
                else -> lambda.valueParameters.firstOrNull()?.name ?: "it"
            }
        val calls = body.collectDescendantsOfType<KtCallExpression>()
        return calls.any { inner ->
            val innerName = inner.calleeExpression?.text
            if (innerName !in SAFE_CHAIN_METHODS) return@any false
            val q = inner.parent as? KtQualifiedExpression
            if (q == null) {
                paramName == "this"
            } else {
                val r = q.receiverExpression
                (r is KtNameReferenceExpression && r.getReferencedName() == paramName) ||
                    (paramName == "this" && r is KtThisExpression)
            }
        }
    }

    private fun isLocalVariableName(
        name: String,
        from: KtExpression,
    ): Boolean {
        var cursor = from.parent
        while (cursor != null) {
            if (cursor is KtBlockExpression) {
                if (cursor.statements.any { it is KtProperty && it.name == name }) return true
            }
            if (cursor is KtDeclarationWithBody) {
                if (cursor.valueParameters.any { it.name == name }) return true
                break
            }
            cursor = cursor.parent
        }
        return false
    }

    private fun isAncestorOrSame(
        ancestor: KtExpression,
        target: KtExpression,
    ): Boolean {
        var current: PsiElement? = target
        while (current != null) {
            if (current === ancestor) return true
            current = current.parent
        }
        return false
    }

    private companion object {
        val AUTO_CLOSEABLE_CLASS_ID = ClassId.fromString("java/lang/AutoCloseable")
        val BASE_STREAM_CLASS_ID = ClassId.fromString("java/util/stream/BaseStream")

        val DEFAULT_IGNORED_CLASSES =
            listOf(
                "java.io.ByteArrayInputStream",
                "java.io.ByteArrayOutputStream",
                "java.io.StringReader",
                "java.io.StringWriter",
                "java.io.CharArrayReader",
                "java.io.CharArrayWriter",
            )

        val FILES_STREAM_METHODS = setOf("list", "walk", "lines", "find")
        val SAFE_CHAIN_METHODS = setOf("use", "useLines", "close")
        val SCOPE_FUNCTIONS = setOf("also", "apply", "let", "run")
        val PASS_THROUGH_CALLS = setOf("checkNotNull", "requireNotNull")

        val NON_ACQUIRING_CALLS =
            setOf(
                "get",
                "getValue",
                "getOrNull",
                "getOrDefault",
                "first",
                "firstOrNull",
                "last",
                "lastOrNull",
                "single",
                "singleOrNull",
                "find",
                "peek",
                "elementAt",
                "findByName",
                "current",
                "cast",
                "filterIsInstance",
            )

        val OWNERSHIP_PREFIXES = setOf("close", "retire", "release", "shutdown", "destroy", "dispose")

        val COLLECTION_ADD_METHODS =
            setOf(
                "add",
                "addAll",
                "put",
                "putIfAbsent",
                "set",
                "lazySet",
                "compareAndSet",
                "getAndSet",
                "offer",
                "push",
                "register",
                "track",
                "adopt",
                "attach",
                "enqueue",
                "plusAssign",
            )
    }
}
