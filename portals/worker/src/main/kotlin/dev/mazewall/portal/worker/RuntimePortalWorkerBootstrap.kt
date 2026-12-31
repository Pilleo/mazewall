package dev.mazewall.portal.worker

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalTypeAdapter
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalServiceManifestCatalog
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import dev.mazewall.portal.spi.RuntimePortalProtocol
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.wire.PortalHandleTableScope
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import dev.mazewall.portal.wire.WorkerHandleTable
import java.net.URLClassLoader
import java.nio.file.Path

internal data class RuntimePortalWorkerConfig(
    val contractClassName: String,
    val implementationClassName: String,
    val schemaFingerprint: String,
    val guestClasspath: List<Path>,
    val typeAdapterClassNames: List<String> = emptyList(),
)

/**
 * Worker-side CLI parsing, generation attestation, and post-Seccomp hidden dispatcher
 * synthesis via JDK 25 `java.lang.classfile` for `Portals.isolate` workers.
 */
internal object RuntimePortalWorkerBootstrap {
    private const val MOD_PUBLIC = 0x0001
    private const val MOD_STATIC = 0x0008
    private const val MOD_ABSTRACT = 0x0400

    fun parse(
        args: Array<String>,
        dispatchersProperty: String? = null,
        guestClasspath: List<Path> = emptyList(),
        containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    ): RuntimePortalWorkerConfig? {
        val contractCount = args.count { it == RuntimePortalProtocol.RUNTIME_CONTRACT_ARG }
        val implCount = args.count { it == RuntimePortalProtocol.RUNTIME_IMPL_ARG }
        val fingerprintCount = args.count { it == RuntimePortalProtocol.RUNTIME_SCHEMA_FINGERPRINT_ARG }
        val typeAdapterClassNames = PortalWorkerLaunchArgs.parseRuntimeTypeAdapters(args)
        if (contractCount == 0 && implCount == 0 && fingerprintCount == 0 && typeAdapterClassNames.isEmpty()) return null
        require(contractCount == 1 && implCount == 1 && fingerprintCount == 1) {
            "runtime portal worker requires ${RuntimePortalProtocol.RUNTIME_CONTRACT_ARG}, " +
                "${RuntimePortalProtocol.RUNTIME_IMPL_ARG}, and ${RuntimePortalProtocol.RUNTIME_SCHEMA_FINGERPRINT_ARG}"
        }
        require(dispatchersProperty.isNullOrBlank()) {
            "runtime portal worker cannot be combined with worker dispatchers property"
        }
        require(
            PortalWorkerArgs.WORKER_GROUP !in args &&
                PortalWorkerArgs.WORKER_BUNDLE !in args &&
                PortalWorkerArgs.ISOLATED_LAUNCH_ID !in args,
        ) {
            "runtime portal worker cannot be combined with generated worker flags"
        }
        val contractClassName = requiredArg(args, RuntimePortalProtocol.RUNTIME_CONTRACT_ARG)
        val implementationClassName = requiredArg(args, RuntimePortalProtocol.RUNTIME_IMPL_ARG)
        val schemaFingerprint = requiredArg(args, RuntimePortalProtocol.RUNTIME_SCHEMA_FINGERPRINT_ARG)
        val _ =
            RuntimePortalProtocol.runtimeManifestAttestationRecord(
                contractClassName,
                implementationClassName,
                schemaFingerprint,
                typeAdapterClassNames,
            )
        require(guestClasspath.isNotEmpty()) {
            "runtime portal worker requires non-empty ${PortalWorkerArgs.GUEST_CLASSPATH}"
        }
        val validatedGuests = RawPortalClasspathValidation.validateHandlerClasspathForWorker(guestClasspath, containmentPolicy)
        return RuntimePortalWorkerConfig(
            contractClassName = contractClassName,
            implementationClassName = implementationClassName,
            schemaFingerprint = schemaFingerprint,
            guestClasspath = validatedGuests,
            typeAdapterClassNames = typeAdapterClassNames,
        )
    }

    fun captureGeneration(
        workerClasspath: String,
        config: RuntimePortalWorkerConfig,
        appLoader: ClassLoader,
    ): PortalWorkerGeneration {
        require(PortalServiceManifestCatalog.load(appLoader).isEmpty()) {
            "runtime portal worker runtime must not expose generated service manifests"
        }
        return PortalWorkerGeneration.captureRuntime(
            workerClasspath = workerClasspath,
            contractClassName = config.contractClassName,
            implementationClassName = config.implementationClassName,
            schemaFingerprint = config.schemaFingerprint,
            guestClasspath = config.guestClasspath,
            typeAdapterClassNames = config.typeAdapterClassNames,
        )
    }

    fun captureRequiredGeneration(
        classpath: String,
        config: RuntimePortalWorkerConfig,
        appLoader: ClassLoader,
    ): PortalWorkerGeneration {
        val boot = PortalWorkerGuestClasspath.combineWithBootPath(emptyList())
        return captureGeneration(if (classpath != boot) classpath else boot, config, appLoader)
    }

    fun createDispatcher(
        config: RuntimePortalWorkerConfig,
        parentLoader: ClassLoader,
        maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
    ): RawPortalDispatcherHandle {
        require(maxResponseBytes in 1..PortalFrame.MAX_PAYLOAD) {
            "runtime portal maxResponseBytes out of bounds: $maxResponseBytes"
        }
        val urls = config.guestClasspath.map { it.toUri().toURL() }.toTypedArray()

        // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back via ResourceRetirement.runWithRollback on failure or transferred to RawPortalDispatcherHandle.
        @Suppress("MissingUseCall")
        val loader = URLClassLoader(urls, parentLoader)
        return ResourceRetirement.runWithRollback(
            action = {
                val contractClass = loadContractClass(config.contractClassName, loader)
                val typeAdapters = loadAndInstantiateTypeAdapters(config.typeAdapterClassNames, loader)
                val synthesized =
                    RuntimePortalSynthesizer.synthesizeDispatcher(contractClass, config.schemaFingerprint, typeAdapters)
                val methodIds = synthesized.methodIds.toSet()
                val callbackMethodIds = synthesized.callbackMethodIds.toSet()
                val implementation =
                    withContextClassLoader(loader) {
                        loadAndInstantiateImplementation(config.implementationClassName, contractClass, loader)
                    }
                val dispatcher =
                    object : PortalWorkerDispatcher {
                        override fun supportsCallbacks(method: PortalMethod): Boolean = method is PortalMethod.Generated && method.wire in callbackMethodIds

                        override fun dispatch(
                            method: PortalMethod,
                            payload: ByteArray,
                            capabilities: List<dev.mazewall.portal.Capability.ReadFd>,
                        ): ByteArray = dispatchWithCallbacks(method, payload, capabilities, callbackSink = null)

                        override fun dispatchWithCallbacks(
                            method: PortalMethod,
                            payload: ByteArray,
                            capabilities: List<dev.mazewall.portal.Capability.ReadFd>,
                            callbackSink: PortalWorkerCallbackSink?,
                        ): ByteArray =
                            withContextClassLoader(loader) {
                                dispatchMethod(
                                    synthesized = synthesized,
                                    methodIds = methodIds,
                                    implementation = implementation,
                                    method = method,
                                    payload = payload,
                                    capabilities = capabilities,
                                    callbackSink = callbackSink,
                                    maxResponseBytes = maxResponseBytes,
                                )
                            }

                        override fun releaseHandles(
                            table: WorkerHandleTable,
                            payload: ByteArray,
                        ): ByteArray =
                            withContextClassLoader(loader) {
                                PortalHandleTableScope.handleReleasePayload(table, payload)
                            }
                    }
                RawPortalDispatcherHandle(dispatcher, AutoCloseable { loader.close() })
            },
            rollback = { loader.close() },
        )
    }

    private fun dispatchMethod(
        synthesized: RuntimePortalSynthesizer.SynthesizedDispatcher,
        methodIds: Set<Int>,
        implementation: Any,
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<dev.mazewall.portal.Capability.ReadFd>,
        callbackSink: PortalWorkerCallbackSink?,
        maxResponseBytes: Int,
    ): ByteArray =
        PortalRequestWriter.withReplyLimit(maxResponseBytes) {
            when (method) {
                is PortalMethod.Generated -> {
                    if (method.wire !in methodIds) throw UnknownPortalMethod(method)
                    val response = synthesized.dispatch(implementation, method.wire, payload, capabilities, callbackSink)
                    if (response.size > maxResponseBytes) {
                        throw PortalMalformedPayloadException(
                            "runtime portal response exceeds configured limit (${response.size} > $maxResponseBytes)",
                        )
                    }
                    response
                }
                PortalMethod.Echo,
                PortalMethod.Checksum,
                PortalMethod.Sleep,
                -> throw PortalMalformedPayloadException("runtime portal worker rejected builtin method: $method")
            }
        }

    private inline fun <T> withContextClassLoader(
        classLoader: ClassLoader,
        block: () -> T,
    ): T {
        val thread = Thread.currentThread()
        val previous = thread.contextClassLoader
        thread.contextClassLoader = classLoader
        return try {
            block()
        } finally {
            thread.contextClassLoader = previous
        }
    }

    private fun requiredArg(
        args: Array<String>,
        flag: String,
    ): String =
        PortalWorkerArgs
            .optionalValue(
                args = args,
                flag = flag,
                duplicateMessage = "duplicate $flag flag",
                missingMessage = "missing or invalid value for $flag",
            )?.takeIf { it.isNotEmpty() && !it.startsWith("--") }
            ?: throw IllegalArgumentException("missing or invalid value for $flag")

    private fun loadContractClass(
        className: String,
        loader: URLClassLoader,
    ): Class<*> {
        val loaded = Class.forName(className, false, loader)
        require(loaded.classLoader === loader) {
            "runtime portal contract must load from guestClasspath: $className"
        }
        require(loaded.isInterface && (loaded.modifiers and MOD_PUBLIC) != 0) {
            "runtime portal contract must be a public interface: $className"
        }
        return loaded
    }

    private fun loadAndInstantiateImplementation(
        className: String,
        contractClass: Class<*>,
        loader: URLClassLoader,
    ): Any {
        val loaded = Class.forName(className, false, loader)
        require(loaded.classLoader === loader) {
            "runtime portal implementation must load from guestClasspath: $className"
        }
        require(contractClass.isAssignableFrom(loaded)) {
            "runtime portal implementation $className does not implement ${contractClass.name}"
        }
        val modifiers = loaded.modifiers
        require(
            !loaded.isInterface &&
                !loaded.isArray &&
                !loaded.isPrimitive &&
                !loaded.isEnum &&
                !loaded.isAnnotation &&
                (modifiers and MOD_PUBLIC) != 0 &&
                (modifiers and MOD_ABSTRACT) == 0 &&
                (loaded.enclosingClass == null || (modifiers and MOD_STATIC) != 0),
        ) {
            "runtime portal implementation must be a public concrete top-level or static class: $className"
        }
        return loaded.getConstructor().newInstance()
    }

    private fun loadAndInstantiateTypeAdapters(
        classNames: List<String>,
        loader: URLClassLoader,
    ): List<PortalTypeAdapter<*, *>> =
        classNames.map { className ->
            val loaded = Class.forName(className, false, loader)
            require(loaded.classLoader === loader) {
                "runtime portal type adapter must load from guestClasspath: $className"
            }
            require(PortalTypeAdapter::class.java.isAssignableFrom(loaded)) {
                "runtime portal type adapter $className does not implement ${PortalTypeAdapter::class.java.name}"
            }
            val modifiers = loaded.modifiers
            require(
                !loaded.isInterface &&
                    !loaded.isArray &&
                    !loaded.isPrimitive &&
                    !loaded.isEnum &&
                    !loaded.isAnnotation &&
                    !loaded.isAnonymousClass &&
                    !loaded.isLocalClass &&
                    (modifiers and MOD_PUBLIC) != 0 &&
                    (modifiers and MOD_ABSTRACT) == 0 &&
                    hasPublicStaticEnclosingChain(loaded),
            ) {
                "runtime portal type adapter must be a public concrete top-level or static class: $className"
            }
            val ctor =
                try {
                    loaded.getConstructor()
                } catch (missing: NoSuchMethodException) {
                    throw IllegalArgumentException(
                        "runtime portal type adapter must declare a public no-arg constructor: $className",
                        missing,
                    )
                }
            require((ctor.modifiers and MOD_PUBLIC) != 0) {
                "runtime portal type adapter no-arg constructor must be public: $className"
            }
            ctor.newInstance() as PortalTypeAdapter<*, *>
        }

    private fun hasPublicStaticEnclosingChain(cls: Class<*>): Boolean {
        var current: Class<*>? = cls
        while (current != null) {
            val mods = current.modifiers
            if ((mods and MOD_PUBLIC) == 0) return false
            if (current.enclosingClass != null && (mods and MOD_STATIC) == 0) return false
            current = current.enclosingClass
        }
        return true
    }
}
