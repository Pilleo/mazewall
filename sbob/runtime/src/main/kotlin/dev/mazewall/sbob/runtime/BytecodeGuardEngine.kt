package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.core.VerifiedSealBundle
import dev.mazewall.sbob.runtime.internal.PoisonClassBuilder
import dev.mazewall.sbob.schema.Sha256

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Logical classloader classification inspected by [BytecodeGuardEngine]. */
public enum class LoaderKind {
    BOOTSTRAP,
    AGENT,
    APP_CLASSLOADER,
    LAUNCHED_CLASSLOADER,
    UNKNOWN,
}

/** Input passed by an instrumentation transformer to evaluate a single class definition or redefinition. */
public class ClassLoadRequest(
    public val loaderKind: LoaderKind,
    public val internalClassName: String?,
    public val classfileBytes: ByteArray,
    public val isRedefinition: Boolean = false,
    public val proxyInterfaces: List<String>? = null,
    public val isHiddenClass: Boolean = false,
    public val hiddenLookupCallerInternal: String? = null,
    public val hiddenNestHostInternal: String? = null,
)

/** Outcome returned by [BytecodeGuardEngine.evaluate]. */
public sealed interface ClassLoadDecision {
    /** Class definition passes all static/dynamic allowlists and proceeds unchanged. */
    public data object Allow : ClassLoadDecision

    /** Class definition violates the closed SBoB contract and is replaced by throwing poison bytecode. */
    public class RejectWithPoison(
        public val reason: String,
        public val poisonBytes: ByteArray,
    ) : ClassLoadDecision
}

/**
 * Stateful, re-entrancy-safe JVM bytecode & proxy guard enforcing `sbob-classes.allow`,
 * `sbob-proxies.allow`, `sbob-loader.sha256`, JEP 371 hidden-class 3-check invariants, and
 * hot-redefinition prevention without requiring `java.lang.instrument` in tests.
 */
public class BytecodeGuardEngine(
    private val bundle: VerifiedSealBundle,
) {
    private val inTransform: ScopedValue<Boolean> = ScopedValue.newInstance()
    private val allowedHiddenCallers: Set<String> = bundle.jvmProfile.classUniverse.allowedJdkHiddenClassCallers
        .toSet()
    private val allowedHiddenHosts: Set<String> = bundle.jvmProfile.classUniverse.hiddenClassLambdaHosts
        .toSet()

    /** Returns `true` when the sealed archive records a nested launcher classloader digest set. */
    public fun hasNestedLoader(): Boolean = bundle.loaderClassDigests.isNotEmpty()

    /** Returns `true` when [internalName] is a sealed nested launcher class recorded in `sbob-loader.sha256`. */
    public fun isRecordedLoaderClass(internalName: String?): Boolean = internalName != null && internalName in bundle.loaderClassDigests

    /** Validates a single JVM class-load event and returns [ClassLoadDecision]. */
    public fun evaluate(request: ClassLoadRequest): ClassLoadDecision {
        val rawName = request.internalClassName ?: "dev/mazewall/sbob/poison/UnnamedClass"
        if (inTransform.orElse(false)) {
            val isBootstrapOrAgent = request.loaderKind == LoaderKind.BOOTSTRAP || request.loaderKind == LoaderKind.AGENT
            return if (isBootstrapOrAgent) {
                ClassLoadDecision.Allow
            } else {
                poison(rawName, "Re-entrant class transform denied outside bootstrap/agent classloader for '$rawName'")
            }
        }
        return ScopedValue.where(inTransform, true).call<ClassLoadDecision, RuntimeException> { evaluateInner(request, rawName) }
    }

    /** Executes [action] with the current thread marked inside an active class transformation (for re-entrancy testing). */
    public fun <T> withTransformInProgress(action: () -> T): T = ScopedValue.where(inTransform, true).call<T, Throwable> { action() }

    private fun evaluateInner(
        request: ClassLoadRequest,
        internalName: String,
    ): ClassLoadDecision {
        if (request.isRedefinition) {
            return poison(internalName, "Runtime class redefinition/retransformation forbidden for '$internalName'")
        }
        if (request.isHiddenClass) {
            return evaluateHiddenClass(request, internalName)
        }
        return when (request.loaderKind) {
            LoaderKind.BOOTSTRAP, LoaderKind.AGENT -> ClassLoadDecision.Allow
            LoaderKind.APP_CLASSLOADER -> evaluateAppClassLoader(request, internalName)
            LoaderKind.LAUNCHED_CLASSLOADER -> evaluateLaunchedClassLoader(request, internalName)
            LoaderKind.UNKNOWN -> poison(internalName, "Unauthorized custom ClassLoader denied for '$internalName'")
        }
    }

    private fun evaluateAppClassLoader(
        request: ClassLoadRequest,
        internalName: String,
    ): ClassLoadDecision {
        if (bundle.loaderClassDigests.isEmpty()) {
            return evaluateLaunchedClassLoader(request, internalName)
        }
        val proxyIfaces = request.proxyInterfaces
        return when {
            internalName in bundle.loaderClassDigests -> verifyLoaderClassDigest(internalName, request.classfileBytes)
            proxyIfaces != null -> evaluateProxyInterfaces(internalName, proxyIfaces)
            else -> poison(internalName, "Unauthorized non-loader class on AppClassLoader: '$internalName'")
        }
    }

    private fun verifyLoaderClassDigest(
        internalName: String,
        classfileBytes: ByteArray,
    ): ClassLoadDecision {
        val expectedSha =
            bundle.loaderClassDigests[internalName]
                ?: return poison(internalName, "Unexpected loader class not in sbob-loader.sha256: '$internalName'")
        val actualSha = Sha256.hex(classfileBytes)
        return if (actualSha == expectedSha) {
            ClassLoadDecision.Allow
        } else {
            poison(internalName, "Loader SHA-256 mismatch for '$internalName': expected=$expectedSha actual=$actualSha")
        }
    }

    private fun evaluateLaunchedClassLoader(
        request: ClassLoadRequest,
        internalName: String,
    ): ClassLoadDecision {
        val proxyIfaces = request.proxyInterfaces
        if (proxyIfaces != null) {
            return evaluateProxyInterfaces(internalName, proxyIfaces)
        }
        return if (internalName in bundle.allowedClasses) {
            ClassLoadDecision.Allow
        } else {
            poison(internalName, "Class '$internalName' absent from sealed sbob-classes.allow (${bundle.allowedClasses.size} allowed)")
        }
    }

    private fun evaluateProxyInterfaces(
        internalName: String,
        proxyInterfaces: List<String>,
    ): ClassLoadDecision {
        val normalizedTuple = proxyInterfaces.map { it.replace('.', '/') }.sorted()
        return if (normalizedTuple in bundle.allowedProxyTuples) {
            ClassLoadDecision.Allow
        } else {
            poison(internalName, "Unauthorized JDK dynamic proxy interface tuple: $normalizedTuple")
        }
    }

    private fun evaluateHiddenClass(
        request: ClassLoadRequest,
        internalName: String,
    ): ClassLoadDecision {
        val caller = request.hiddenLookupCallerInternal
        val host = request.hiddenNestHostInternal
        val callerOk = caller != null && caller in allowedHiddenCallers
        val isBootstrapJdkHidden =
            request.loaderKind == LoaderKind.BOOTSTRAP &&
                (host == null || host.startsWith("java/") || host.startsWith("jdk/"))
        val hostOk = isBootstrapJdkHidden || (host != null && host in allowedHiddenHosts)
        val bytesOk = request.classfileBytes.isNotEmpty()
        return if (callerOk && hostOk && bytesOk) {
            ClassLoadDecision.Allow
        } else {
            poison(
                internalName,
                "Unauthorized hidden class definition: caller=${caller ?: "none"} host=${host ?: "none"} bytes=${request.classfileBytes.size}",
            )
        }
    }

    private fun poison(
        internalName: String,
        reason: String,
    ): ClassLoadDecision.RejectWithPoison =
        ClassLoadDecision.RejectWithPoison(
            reason = reason,
            poisonBytes = PoisonClassBuilder.buildPoisonClassBytes(internalName, reason),
        )
}
