package io.mazewall.sbob.agent

import io.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
import io.mazewall.sbob.runtime.BytecodeGuardEngine
import io.mazewall.sbob.runtime.ClassLoadDecision
import io.mazewall.sbob.runtime.ClassLoadRequest
import io.mazewall.sbob.runtime.LoaderKind
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.NestHostAttribute
import java.lang.instrument.ClassFileTransformer
import java.security.ProtectionDomain

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * `java.lang.instrument.ClassFileTransformer` enforcing `sbob-classes.allow`,
 * `sbob-proxies.allow`, `sbob-loader.sha256`, JEP 371 hidden-class 3-check invariants, and
 * hot-redefinition prevention via [BytecodeGuardEngine].
 */
public class SbobClassFileTransformer(
    private val guardEngine: BytecodeGuardEngine,
    private val agentClassLoader: ClassLoader? = SbobClassFileTransformer::class.java.classLoader,
    private val systemClassLoader: ClassLoader? = ClassLoader.getSystemClassLoader(),
    private val hiddenCallerResolver: () -> String? = Companion::defaultHiddenCallerResolver,
    private val rewriteNativeLoadCalls: Boolean = true,
) : ClassFileTransformer {
    private val platformClassLoader: ClassLoader? = ClassLoader.getPlatformClassLoader()

    /** Intercepts module-aware class definition and retransformation events. */
    public override fun transform(
        module: Module?,
        loader: ClassLoader?,
        className: String?,
        classBeingRedefined: Class<*>?,
        protectionDomain: ProtectionDomain?,
        classfileBuffer: ByteArray?,
    ): ByteArray? = evaluateTransform(loader, className, classBeingRedefined != null, classfileBuffer)

    /** Intercepts classical 5-argument class definition and retransformation events. */
    public override fun transform(
        loader: ClassLoader?,
        className: String?,
        classBeingRedefined: Class<*>?,
        protectionDomain: ProtectionDomain?,
        classfileBuffer: ByteArray?,
    ): ByteArray? = evaluateTransform(loader, className, classBeingRedefined != null, classfileBuffer)

    private fun evaluateTransform(
        loader: ClassLoader?,
        className: String?,
        isRedefinition: Boolean,
        classfileBuffer: ByteArray?,
    ): ByteArray? {
        val bytes = classfileBuffer ?: return null
        val loaderKind = classifyLoader(loader, className)
        val isHidden = className == null
        val proxyIfaces = if (!isHidden && isDynamicProxyName(className)) extractProxyInterfaces(bytes) else null
        val hiddenCaller = if (isHidden) hiddenCallerResolver() else null
        val hiddenHost = if (isHidden) extractNestHost(bytes) else null
        val request =
            ClassLoadRequest(
                loaderKind = loaderKind,
                internalClassName = className,
                classfileBytes = bytes,
                isRedefinition = isRedefinition,
                proxyInterfaces = proxyIfaces,
                isHiddenClass = isHidden,
                hiddenLookupCallerInternal = hiddenCaller,
                hiddenNestHostInternal = hiddenHost,
            )
        return when (val decision = guardEngine.evaluate(request)) {
            is ClassLoadDecision.Allow ->
                if (rewriteNativeLoadCalls && (loaderKind == LoaderKind.LAUNCHED_CLASSLOADER || isHidden)) {
                    NativeLibraryCallSiteRewriter.rewriteIfNeeded(bytes, loader)
                } else {
                    null
                }
            is ClassLoadDecision.RejectWithPoison -> {
                System.err.println("[SBOB-AGENT POISON_CLASS] ${decision.reason}")
                decision.poisonBytes
            }
        }
    }

    private fun classifyLoader(
        loader: ClassLoader?,
        className: String?,
    ): LoaderKind =
        when {
            loader == null || loader === platformClassLoader -> LoaderKind.BOOTSTRAP
            loader === agentClassLoader && agentClassLoader !== systemClassLoader -> LoaderKind.AGENT
            loader === systemClassLoader ->
                if (className != null && className.startsWith(BOOT_LOADER_PREFIX)) {
                    LoaderKind.APP_CLASSLOADER
                } else if (loader === agentClassLoader) {
                    LoaderKind.AGENT
                } else {
                    LoaderKind.APP_CLASSLOADER
                }
            else -> LoaderKind.LAUNCHED_CLASSLOADER
        }

    private fun isDynamicProxyName(internalName: String?): Boolean =
        internalName != null &&
            (
                internalName.startsWith("jdk/proxy") ||
                    internalName.startsWith("com/sun/proxy/") ||
                    internalName.contains("/\$Proxy")
            )

    private fun extractProxyInterfaces(bytes: ByteArray): List<String>? =
        runCatching {
            val model = ClassFile.of().parse(bytes)
            model.interfaces().map { it.asInternalName() }
        }.getOrNull()

    private fun extractNestHost(bytes: ByteArray): String? =
        runCatching {
            val model = ClassFile.of().parse(bytes)
            model
                .attributes()
                .filterIsInstance<NestHostAttribute>()
                .firstOrNull()
                ?.nestHost()
                ?.asInternalName()
        }.getOrNull()

    public companion object {
        private const val BOOT_LOADER_PREFIX = "org/springframework/boot/loader/"
        private val skippedCallerPrefixes =
            listOf(
                "io/mazewall/sbob/agent/",
                "io/mazewall/sbob/runtime/",
                "sun/instrument/",
                "java/lang/instrument/",
                "java/lang/invoke/MethodHandles",
            )

        private fun defaultHiddenCallerResolver(): String? {
            val walker = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
            return walker.walk { stream ->
                stream
                    .map { it.declaringClass.name.replace('.', '/') }
                    .filter { internal -> skippedCallerPrefixes.none { internal.startsWith(it) } }
                    .findFirst()
                    .orElse(null)
            }
        }
    }
}
