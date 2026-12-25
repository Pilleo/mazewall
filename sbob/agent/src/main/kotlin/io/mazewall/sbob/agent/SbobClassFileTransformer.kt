package io.mazewall.sbob.agent

import io.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
import io.mazewall.sbob.runtime.BytecodeGuardEngine
import io.mazewall.sbob.runtime.ClassLoadDecision
import io.mazewall.sbob.runtime.ClassLoadRequest
import io.mazewall.sbob.runtime.LoaderKind
import io.mazewall.sbob.runtime.SbobObservationRecorder
import java.io.IOException
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.NestHostAttribute
import java.lang.instrument.ClassFileTransformer
import java.net.URISyntaxException
import java.nio.file.FileSystemNotFoundException
import java.nio.file.Path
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
    private val observeRecorder: SbobObservationRecorder? = null,
    sealedRootPath: Path? = null,
    private val proxyCallerValidator: () -> Boolean = Companion::defaultProxyCallerValidator,
    private val trustedLaunchedLoaderPredicate: ((ClassLoader) -> Boolean)? = null,
) : ClassFileTransformer {
    private val platformClassLoader: ClassLoader? = ClassLoader.getPlatformClassLoader()
    private val agentCodeSourcePath: Path? =
        canonicalCodeSourcePath(SbobClassFileTransformer::class.java.protectionDomain)
            ?: canonicalCodeSourcePath(SbobAgent::class.java.protectionDomain)
    private val canonicalSealedRoot: Path? = sealedRootPath?.let(::toRealOrNormalizedPath)

    /** Intercepts module-aware class definition and retransformation events. */
    public override fun transform(
        module: Module?,
        loader: ClassLoader?,
        className: String?,
        classBeingRedefined: Class<*>?,
        protectionDomain: ProtectionDomain?,
        classfileBuffer: ByteArray?,
    ): ByteArray? = evaluateTransform(module, loader, className, classBeingRedefined != null, protectionDomain, classfileBuffer)

    /** Intercepts classical 5-argument class definition and retransformation events. */
    public override fun transform(
        loader: ClassLoader?,
        className: String?,
        classBeingRedefined: Class<*>?,
        protectionDomain: ProtectionDomain?,
        classfileBuffer: ByteArray?,
    ): ByteArray? = evaluateTransform(null, loader, className, classBeingRedefined != null, protectionDomain, classfileBuffer)

    private fun evaluateTransform(
        module: Module?,
        loader: ClassLoader?,
        className: String?,
        isRedefinition: Boolean,
        protectionDomain: ProtectionDomain?,
        classfileBuffer: ByteArray?,
    ): ByteArray? {
        val bytes = classfileBuffer ?: return null
        val loaderKind = classifyLoader(module, loader, className, protectionDomain)
        val isHidden = className == null
        val request = buildRequest(loaderKind, className, isHidden, isRedefinition, bytes)
        return when (val decision = guardEngine.evaluate(request)) {
            is ClassLoadDecision.Allow -> maybeRewrite(bytes, loader, loaderKind, isHidden)
            is ClassLoadDecision.RejectWithPoison -> handleRejection(request, decision, loader)
        }
    }

    private fun buildRequest(
        loaderKind: LoaderKind,
        className: String?,
        isHidden: Boolean,
        isRedefinition: Boolean,
        bytes: ByteArray,
    ): ClassLoadRequest =
        ClassLoadRequest(
            loaderKind = loaderKind,
            internalClassName = className,
            classfileBytes = bytes,
            isRedefinition = isRedefinition,
            proxyInterfaces = if (!isHidden && isDynamicProxyName(className)) extractProxyInterfaces(bytes) else null,
            isHiddenClass = isHidden,
            hiddenLookupCallerInternal = if (isHidden) hiddenCallerResolver() else null,
            hiddenNestHostInternal = if (isHidden) extractNestHost(bytes) else null,
        )

    private fun handleRejection(
        request: ClassLoadRequest,
        decision: ClassLoadDecision.RejectWithPoison,
        loader: ClassLoader?,
    ): ByteArray? {
        val recorder = observeRecorder
        if (recorder == null) {
            System.err.println("[SBOB-AGENT POISON_CLASS] ${decision.reason}")
            return decision.poisonBytes
        }
        recordObservedRejection(recorder, request, decision.reason)
        System.err.println("[SBOB-AGENT OBSERVE_ONLY] Would reject class/proxy: ${decision.reason}")
        return if (request.isRedefinition) {
            null
        } else {
            maybeRewrite(request.classfileBytes, loader, request.loaderKind, request.isHiddenClass)
        }
    }

    private fun maybeRewrite(
        bytes: ByteArray,
        loader: ClassLoader?,
        loaderKind: LoaderKind,
        isHidden: Boolean,
    ): ByteArray? =
        if (rewriteNativeLoadCalls &&
            (loaderKind == LoaderKind.LAUNCHED_CLASSLOADER || loaderKind == LoaderKind.APP_CLASSLOADER || isHidden)
        ) {
            NativeLibraryCallSiteRewriter.rewriteIfNeeded(bytes, loader)
        } else {
            null
        }

    private fun recordObservedRejection(
        recorder: SbobObservationRecorder,
        request: ClassLoadRequest,
        reason: String,
    ) {
        when {
            request.isRedefinition -> recorder.recordBytecodeViolation(reason)
            request.isHiddenClass ->
                recorder.recordUnauthorizedHiddenClass(
                    request.hiddenLookupCallerInternal,
                    request.hiddenNestHostInternal,
                    reason,
                )
            request.proxyInterfaces != null ->
                recorder.recordMissingProxyTuple(checkNotNull(request.proxyInterfaces))
            (
                request.loaderKind == LoaderKind.LAUNCHED_CLASSLOADER ||
                    (request.loaderKind == LoaderKind.APP_CLASSLOADER && !guardEngine.hasNestedLoader())
            ) &&
                request.internalClassName != null ->
                recorder.recordMissingClass(checkNotNull(request.internalClassName))
            else -> recorder.recordBytecodeViolation(reason)
        }
    }

    private fun classifyLoader(
        module: Module?,
        loader: ClassLoader?,
        className: String?,
        protectionDomain: ProtectionDomain?,
    ): LoaderKind =
        when {
            loader == null || loader === platformClassLoader || isBootLayerNamedModule(module) -> LoaderKind.BOOTSTRAP
            loader === agentClassLoader && agentClassLoader !== systemClassLoader -> LoaderKind.AGENT
            loader === systemClassLoader -> classifySystemLoader(className, protectionDomain)
            isTrustedLaunchedLoader(loader) && isProtectionDomainWithinSealedRoot(protectionDomain) -> LoaderKind.LAUNCHED_CLASSLOADER
            else -> LoaderKind.UNKNOWN
        }

    private fun classifySystemLoader(
        className: String?,
        protectionDomain: ProtectionDomain?,
    ): LoaderKind =
        if (guardEngine.isRecordedLoaderClass(className)) {
            LoaderKind.APP_CLASSLOADER
        } else if (systemClassLoader === agentClassLoader && isFromAgentCodeSource(protectionDomain)) {
            LoaderKind.AGENT
        } else {
            LoaderKind.APP_CLASSLOADER
        }

    private fun isTrustedLaunchedLoader(loader: ClassLoader): Boolean {
        trustedLaunchedLoaderPredicate?.let { return it(loader) }
        val loaderClass = loader.javaClass
        val loaderInternal = loaderClass.name.replace('.', '/')
        val isKnownLauncher =
            guardEngine.isRecordedLoaderClass(loaderInternal) ||
                loaderInternal == QUARKUS_RUNNER_LOADER_INTERNAL
        return isKnownLauncher && loaderClass.classLoader === systemClassLoader
    }

    private fun isProtectionDomainWithinSealedRoot(protectionDomain: ProtectionDomain?): Boolean {
        val expectedRoot = canonicalSealedRoot
        val location = protectionDomain?.codeSource?.location
        return if (expectedRoot == null || location == null) {
            true
        } else {
            val resolved = resolveLocalLocationPath(location)
            resolved != null && (resolved == expectedRoot || resolved.startsWith(expectedRoot))
        }
    }

    private fun resolveLocalLocationPath(location: java.net.URL): Path? {
        val rawUri =
            when (location.protocol) {
                "file" -> location.toURI()
                "jar" -> {
                    val inner = location.file.substringBefore("!/")
                    if (!inner.startsWith("file:")) return null
                    java.net.URI(inner)
                }
                else -> return null
            }
        return try {
            toRealOrNormalizedPath(Path.of(rawUri))
        } catch (_: URISyntaxException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: FileSystemNotFoundException) {
            null
        }
    }

    private fun isFromAgentCodeSource(protectionDomain: ProtectionDomain?): Boolean {
        val expected = agentCodeSourcePath ?: return false
        return canonicalCodeSourcePath(protectionDomain) == expected
    }

    private fun canonicalCodeSourcePath(protectionDomain: ProtectionDomain?): Path? {
        val location = protectionDomain?.codeSource?.location ?: return null
        if (location.protocol != "file") {
            return null
        }
        return try {
            toRealOrNormalizedPath(Path.of(location.toURI()))
        } catch (_: URISyntaxException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: FileSystemNotFoundException) {
            null
        }
    }

    private fun toRealOrNormalizedPath(path: Path): Path =
        try {
            path.toRealPath()
        } catch (_: IOException) {
            path.toAbsolutePath().normalize()
        }

    private fun isBootLayerNamedModule(module: Module?): Boolean = module != null && module.isNamed && module.layer === ModuleLayer.boot()

    private fun isDynamicProxyName(internalName: String?): Boolean =
        internalName != null &&
            (
                internalName.startsWith("jdk/proxy") ||
                    internalName.startsWith("com/sun/proxy/") ||
                    internalName.contains("/\$Proxy")
            )

    private fun extractProxyInterfaces(bytes: ByteArray): List<String> {
        if (!proxyCallerValidator()) {
            return listOf(MALFORMED_CLASSFILE_SENTINEL)
        }
        return try {
            val model = ClassFile.of().parse(bytes)
            if (isValidProxyClassModel(model)) {
                model.interfaces().map { it.asInternalName() }
            } else {
                listOf(MALFORMED_CLASSFILE_SENTINEL)
            }
        } catch (_: IllegalArgumentException) {
            listOf(MALFORMED_CLASSFILE_SENTINEL)
        }
    }

    private fun isValidProxyClassModel(model: java.lang.classfile.ClassModel): Boolean {
        val flags = model.flags().flagsMask()
        val headerOk =
            model.superclass().orElse(null)?.asInternalName() == JDK_PROXY_SUPERCLASS &&
                (flags and ClassFile.ACC_FINAL) != 0 &&
                (flags and (ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)) == 0
        return headerOk &&
            model.fields().all(::isValidProxyField) &&
            model.methods().all(::isValidProxyMethod)
    }

    private fun isValidProxyField(field: java.lang.classfile.FieldModel): Boolean {
        val requiredFlags = ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC or ClassFile.ACC_FINAL
        return (field.flags().flagsMask() and requiredFlags) == requiredFlags &&
            field.fieldTypeSymbol().descriptorString() == METHOD_DESCRIPTOR
    }

    private fun isValidProxyMethod(method: java.lang.classfile.MethodModel): Boolean {
        val methodName = method.methodName().stringValue()
        val descOk =
            methodName != "<init>" || method.methodTypeSymbol().descriptorString() == PROXY_INIT_DESCRIPTOR
        val codeOk =
            method
                .code()
                .orElse(null)
                ?.all { element ->
                    element !is java.lang.classfile.instruction.InvokeInstruction ||
                        element.owner().asInternalName().startsWith(JAVA_LANG_PREFIX)
                } ?: true
        return descOk && codeOk
    }

    private fun extractNestHost(bytes: ByteArray): String? =
        try {
            val model = ClassFile.of().parse(bytes)
            model
                .attributes()
                .filterIsInstance<NestHostAttribute>()
                .firstOrNull()
                ?.nestHost()
                ?.asInternalName()
        } catch (_: IllegalArgumentException) {
            MALFORMED_CLASSFILE_SENTINEL
        }

    public companion object {
        private const val JDK_PROXY_SUPERCLASS = "java/lang/reflect/Proxy"
        private const val QUARKUS_RUNNER_LOADER_INTERNAL = "io/quarkus/bootstrap/runner/RunnerClassLoader"
        private const val METHOD_DESCRIPTOR = "Ljava/lang/reflect/Method;"
        private const val PROXY_INIT_DESCRIPTOR = "(Ljava/lang/reflect/InvocationHandler;)V"
        private const val JAVA_LANG_PREFIX = "java/lang/"
        private const val MALFORMED_CLASSFILE_SENTINEL = "<malformed-classfile>"
        private val jdkProxyCallerClasses =
            setOf(
                "java.lang.reflect.ProxyGenerator",
                "java.lang.reflect.Proxy",
                "java.lang.reflect.Proxy\$ProxyBuilder",
            )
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

        private fun defaultProxyCallerValidator(): Boolean =
            StackWalker
                .getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
                .walk { stream ->
                    stream.anyMatch { frame -> frame.declaringClass.name in jdkProxyCallerClasses }
                }
    }
}
