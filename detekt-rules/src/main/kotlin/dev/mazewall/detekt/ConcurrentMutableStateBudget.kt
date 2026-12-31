package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.expressions.returnType
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaClassKind
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.isMarkedNullable
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.name.ClassId
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtDeclarationWithReturnType
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtParameter
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid

/**
 * Limits mutable state sprawl in concurrent classes (those containing locks, `synchronized`,
 * `@Volatile`, atomics, or concurrent collections). Non-concurrent builders and accumulators
 * are ignored.
 *
 * To prevent gaming the budget by moving fields into a passive helper object, mutable fields
 * inside referenced non-concurrent, non-sealed classes are counted transitively up to depth 2.
 */
class ConcurrentMutableStateBudget(
    config: Config,
) : Rule(
        config,
        "Concurrent classes should keep mutable state compact by collapsing scattered vars into an immutable sealed state machine.",
    ),
    RequiresAnalysisApi {
    @Configuration(
        "Maximum mutable state slots (var properties, mutable collections, atomics, plus passive mutable holder fields) allowed in a concurrent class.",
    )
    private val maxMutableFields: Int by config(6)

    @Configuration("Maximum nullable or Boolean var properties allowed in a concurrent class.")
    private val maxNullableOrBooleanVars: Int by config(3)

    override fun visitClassOrObject(classOrObject: KtClassOrObject) {
        super.visitClassOrObject(classOrObject)
        if (shouldSkipDeclaration(classOrObject)) return

        val counts = analyze(classOrObject) {
            fun resolveTypeFqName(type: KaType): String? {
                val symbol = type.symbol as? KaNamedClassSymbol ?: return null
                return symbol.classId?.asFqNameString()
            }

            fun hasConcurrency(owner: KtClassOrObject): Boolean {
                val stored = directStoredDeclarations(owner)
                if (stored.any { hasAnnotation(it, "Volatile") }) return true
                if (hasDirectSynchronizedAnnotation(owner)) return true
                if (hasDirectSynchronizedCall(owner)) return true
                return stored.any { decl ->
                    val fqName = resolveTypeFqName(decl.returnType)
                    fqName != null && isConcurrencyPrimitiveType(fqName)
                }
            }

            fun count(
                owner: KtClassOrObject,
                depth: Int,
                visited: MutableSet<ClassId>,
            ): StateCounts {
                var mutableSlots = 0
                var nullableOrBooleanVars = 0

                for (declaration in directStoredDeclarations(owner)) {
                    val isVar = isMutableProperty(declaration)
                    val resolvedType = declaration.returnType
                    val fqName = resolveTypeFqName(resolvedType)

                    if (isVar) {
                        mutableSlots++
                        if (resolvedType.isMarkedNullable || fqName == "kotlin.Boolean") {
                            nullableOrBooleanVars++
                        }
                    } else if (fqName != null && isMutableContainerType(fqName)) {
                        mutableSlots++
                    } else if (depth < MAX_HOLDER_DEPTH) {
                        val sym = resolvedType.symbol as? KaNamedClassSymbol
                        val classId = sym?.classId
                        val pkg = classId?.packageFqName?.asString().orEmpty()
                        val isStdlib = STDLIB_PACKAGE_PREFIXES.any { pkg == it.removeSuffix(".") || pkg.startsWith(it) }
                        val holderKt = sym?.psi as? KtClass
                        if (sym != null &&
                            classId != null &&
                            holderKt != null &&
                            sym.classKind == KaClassKind.CLASS &&
                            sym.modality != KaSymbolModality.SEALED &&
                            !isStdlib &&
                            !shouldSkipDeclaration(holderKt) &&
                            !hasConcurrency(holderKt) &&
                            visited.add(classId)
                        ) {
                            val holderCounts = count(holderKt, depth + 1, visited)
                            mutableSlots += holderCounts.mutableSlots
                            nullableOrBooleanVars += holderCounts.nullableOrBooleanVars
                        }
                    }
                }
                return StateCounts(mutableSlots, nullableOrBooleanVars)
            }

            if (!hasConcurrency(classOrObject)) return@analyze null
            count(classOrObject, depth = 0, visited = mutableSetOf())
        } ?: return

        if (counts.mutableSlots > maxMutableFields || counts.nullableOrBooleanVars > maxNullableOrBooleanVars) {
            val name = classOrObject.name ?: "<anonymous>"
            report(
                Finding(
                    Entity.atName(classOrObject),
                    "Concurrent class '$name' has ${counts.mutableSlots} mutable state slots (max $maxMutableFields) " +
                        "and ${counts.nullableOrBooleanVars} nullable/Boolean vars (max $maxNullableOrBooleanVars). " +
                        "Collapse scattered mutable fields into an immutable sealed state machine.",
                ),
            )
        }
    }

    private fun shouldSkipDeclaration(classOrObject: KtClassOrObject): Boolean {
        if (classOrObject is KtObjectDeclaration) {
            return classOrObject.isObjectLiteral() || classOrObject.isCompanion()
        }
        val klass = classOrObject as? KtClass ?: return true
        return klass.isInterface() || klass.isEnum() || klass.isAnnotation() || klass.hasModifier(KtTokens.SEALED_KEYWORD)
    }

    private fun directStoredDeclarations(owner: KtClassOrObject): List<KtDeclarationWithReturnType> {
        val body = owner.declarations
            .filterIsInstance<KtProperty>()
            .filter { it.initializer != null || it.delegate != null || it.getter == null }
        val constructor = owner.primaryConstructor
            ?.valueParameters
            .orEmpty()
            .filter { it.hasValOrVar() }
        return body + constructor
    }

    private fun hasDirectSynchronizedAnnotation(owner: KtClassOrObject): Boolean =
        owner.declarations.any { declaration ->
            when (declaration) {
                is KtNamedFunction -> hasAnnotation(declaration, "Synchronized")
                is KtProperty -> declaration.accessors.any { hasAnnotation(it, "Synchronized") }
                is KtPropertyAccessor -> hasAnnotation(declaration, "Synchronized")
                else -> false
            }
        }

    private fun hasDirectSynchronizedCall(owner: KtClassOrObject): Boolean {
        val body = owner.body ?: return false
        var found = false
        for (declaration in body.declarations) {
            if (declaration is KtClassOrObject) continue
            declaration.accept(
                object : KtTreeVisitorVoid() {
                    override fun visitClassOrObject(classOrObject: KtClassOrObject) {
                        // Do not descend into nested classes/objects.
                    }

                    override fun visitCallExpression(expression: KtCallExpression) {
                        if (found) return
                        if (expression.calleeExpression?.text == "synchronized") {
                            found = true
                            return
                        }
                        super.visitCallExpression(expression)
                    }
                },
            )
            if (found) return true
        }
        return false
    }

    private fun isMutableProperty(declaration: KtDeclarationWithReturnType): Boolean =
        when (declaration) {
            is KtProperty -> declaration.isVar
            is KtParameter -> declaration.isMutable
            else -> false
        }

    private fun hasAnnotation(
        annotated: KtAnnotated,
        simpleName: String,
    ): Boolean =
        annotated.annotationEntries.any { entry ->
            entry.shortName?.asString() == simpleName
        }

    private fun isConcurrencyPrimitiveType(fqName: String): Boolean =
        fqName.startsWith("java.util.concurrent.atomic.") ||
            fqName.startsWith("java.util.concurrent.ConcurrentHashMap") ||
            fqName in CONCURRENCY_PRIMITIVE_TYPES

    private fun isMutableContainerType(fqName: String): Boolean =
        fqName.startsWith("java.util.concurrent.atomic.") ||
            fqName.startsWith("java.util.concurrent.ConcurrentHashMap") ||
            fqName in MUTABLE_CONTAINER_TYPES

    private data class StateCounts(
        val mutableSlots: Int,
        val nullableOrBooleanVars: Int,
    ) {
        companion object {
            val ZERO = StateCounts(0, 0)
        }
    }

    private companion object {
        const val MAX_HOLDER_DEPTH = 2

        val STDLIB_PACKAGE_PREFIXES = listOf("java.", "javax.", "kotlin.", "kotlinx.", "sun.", "jdk.")

        val CONCURRENT_COLLECTION_TYPES =
            setOf(
                "java.util.concurrent.CopyOnWriteArrayList",
                "java.util.concurrent.CopyOnWriteArraySet",
                "java.util.concurrent.ConcurrentLinkedQueue",
                "java.util.concurrent.ConcurrentLinkedDeque",
                "java.util.concurrent.ConcurrentSkipListMap",
                "java.util.concurrent.ConcurrentSkipListSet",
                "java.util.concurrent.BlockingQueue",
                "java.util.concurrent.ArrayBlockingQueue",
                "java.util.concurrent.LinkedBlockingQueue",
                "java.util.concurrent.LinkedBlockingDeque",
                "java.util.concurrent.LinkedTransferQueue",
                "java.util.concurrent.SynchronousQueue",
                "java.util.concurrent.PriorityBlockingQueue",
                "java.util.concurrent.DelayQueue",
            )

        val CONCURRENCY_PRIMITIVE_TYPES =
            CONCURRENT_COLLECTION_TYPES + setOf(
                "java.util.concurrent.locks.Lock",
                "java.util.concurrent.locks.ReentrantLock",
                "java.util.concurrent.locks.ReadWriteLock",
                "java.util.concurrent.locks.ReentrantReadWriteLock",
                "java.util.concurrent.locks.StampedLock",
                "java.util.concurrent.locks.Condition",
                "java.util.concurrent.CountDownLatch",
                "java.util.concurrent.Semaphore",
                "java.util.concurrent.CyclicBarrier",
                "java.util.concurrent.Phaser",
                "java.util.concurrent.Exchanger",
                "java.lang.invoke.VarHandle",
                "kotlinx.coroutines.sync.Mutex",
                "kotlinx.coroutines.sync.Semaphore",
                "kotlinx.coroutines.channels.Channel",
            )

        val MUTABLE_CONTAINER_TYPES =
            CONCURRENT_COLLECTION_TYPES + setOf(
                "kotlin.collections.MutableList",
                "kotlin.collections.MutableSet",
                "kotlin.collections.MutableMap",
                "kotlin.collections.MutableCollection",
                "kotlin.collections.ArrayDeque",
                "java.util.ArrayList",
                "java.util.LinkedList",
                "java.util.HashMap",
                "java.util.LinkedHashMap",
                "java.util.TreeMap",
                "java.util.IdentityHashMap",
                "java.util.WeakHashMap",
                "java.util.HashSet",
                "java.util.LinkedHashSet",
                "java.util.TreeSet",
                "java.util.ArrayDeque",
                "java.util.PriorityQueue",
                "java.util.Vector",
                "java.util.Hashtable",
                "java.util.Stack",
                "java.util.BitSet",
            )
    }
}
