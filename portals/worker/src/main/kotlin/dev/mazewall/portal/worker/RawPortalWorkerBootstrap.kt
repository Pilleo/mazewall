package dev.mazewall.portal.worker

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.RawPortalHandler
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalServiceManifestCatalog
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import dev.mazewall.portal.spi.RawPortalProtocol
import dev.mazewall.portal.wire.PortalMethod
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Path

internal data class RawPortalWorkerConfig(
    val handlerClassName: String,
    val handlerClasspath: List<Path>,
)

internal class RawPortalDispatcherHandle(
    val dispatcher: PortalWorkerDispatcher,
    val closeable: AutoCloseable,
)

/**
 * Worker-side CLI parsing, generation attestation, and post-Seccomp `URLClassLoader`
 * handler loading for codegen-free `RawPortal` workers.
 */
internal object RawPortalWorkerBootstrap {
    private const val MOD_PUBLIC = 0x0001
    private const val MOD_STATIC = 0x0008
    private const val MOD_ABSTRACT = 0x0400

    fun parse(
        args: Array<String>,
        dispatchersProperty: String? = null,
        containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    ): RawPortalWorkerConfig? {
        val handlerCount = args.count { it == RawPortalProtocol.RAW_HANDLER_ARG }
        val classpathCount = args.count { it == RawPortalProtocol.RAW_CLASSPATH_ARG }
        if (handlerCount == 0 && classpathCount == 0) return null
        require(handlerCount == 1 && classpathCount == 1) {
            "raw portal worker requires both ${RawPortalProtocol.RAW_HANDLER_ARG} and ${RawPortalProtocol.RAW_CLASSPATH_ARG}"
        }
        require(dispatchersProperty.isNullOrBlank()) {
            "raw portal worker cannot be combined with worker dispatchers property"
        }
        require(
            PortalWorkerArgs.WORKER_GROUP !in args &&
                PortalWorkerArgs.WORKER_BUNDLE !in args &&
                PortalWorkerArgs.ISOLATED_LAUNCH_ID !in args,
        ) {
            "raw portal worker cannot be combined with generated worker flags"
        }
        val handlerClassName =
            PortalWorkerArgs
                .optionalValue(
                    args = args,
                    flag = RawPortalProtocol.RAW_HANDLER_ARG,
                    duplicateMessage = "raw portal worker requires both ${RawPortalProtocol.RAW_HANDLER_ARG} and ${RawPortalProtocol.RAW_CLASSPATH_ARG}",
                    missingMessage = "missing or invalid value for ${RawPortalProtocol.RAW_HANDLER_ARG}",
                )?.takeIf { it.isNotEmpty() && !it.startsWith("--") }
                ?: throw IllegalArgumentException("missing or invalid value for ${RawPortalProtocol.RAW_HANDLER_ARG}")
        RawPortalProtocol.validateHandlerClassName(handlerClassName)
        val rawClasspath =
            PortalWorkerArgs
                .optionalValue(
                    args = args,
                    flag = RawPortalProtocol.RAW_CLASSPATH_ARG,
                    duplicateMessage = "raw portal worker requires both ${RawPortalProtocol.RAW_HANDLER_ARG} and ${RawPortalProtocol.RAW_CLASSPATH_ARG}",
                    missingMessage = "missing or invalid value for ${RawPortalProtocol.RAW_CLASSPATH_ARG}",
                )?.takeIf { it.isNotEmpty() && !it.startsWith("--") }
                ?: throw IllegalArgumentException("missing or invalid value for ${RawPortalProtocol.RAW_CLASSPATH_ARG}")
        val handlerPaths = parseHandlerClasspath(rawClasspath, containmentPolicy)
        return RawPortalWorkerConfig(handlerClassName, handlerPaths)
    }

    fun captureGeneration(
        workerClasspath: String,
        config: RawPortalWorkerConfig,
        appLoader: ClassLoader,
    ): PortalWorkerGeneration {
        require(PortalServiceManifestCatalog.load(appLoader).isEmpty()) {
            "raw portal worker runtime must not expose generated service manifests"
        }
        return PortalWorkerGeneration.captureRaw(workerClasspath, config.handlerClassName, config.handlerClasspath)
    }

    fun createDispatcher(
        config: RawPortalWorkerConfig,
        parentLoader: ClassLoader,
        maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
    ): RawPortalDispatcherHandle {
        require(maxResponseBytes in 1..PortalFrame.MAX_PAYLOAD) {
            "raw portal maxResponseBytes out of bounds: $maxResponseBytes"
        }
        val urls = config.handlerClasspath.map { it.toUri().toURL() }.toTypedArray()

        // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back via ResourceRetirement.runWithRollback on failure or transferred to RawPortalDispatcherHandle.
        @Suppress("MissingUseCall")
        val loader = URLClassLoader(urls, parentLoader)
        return dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = {
                val handler = loadAndInstantiateHandler(config.handlerClassName, loader)
                val dispatcher = PortalWorkerDispatcher { method, payload, capabilities ->
                    dispatchRaw(handler, method, payload, capabilities, maxResponseBytes)
                }
                RawPortalDispatcherHandle(dispatcher, AutoCloseable { loader.close() })
            },
            rollback = { loader.close() },
        )
    }

    private fun parseHandlerClasspath(
        rawClasspath: String,
        containmentPolicy: PortalContainmentPolicy,
    ): List<Path> {
        require(rawClasspath.isNotBlank() && rawClasspath.length <= PortalMeasurementBudget.MAX_CLASSPATH_CHARS) {
            "raw portal handler classpath exceeds bounds"
        }
        val entries = rawClasspath.split(File.pathSeparatorChar)
        require(entries.size in 1..PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "raw portal handler classpath entry count out of bounds"
        }
        val paths =
            entries.map { entry ->
                require(entry.isNotBlank()) {
                    "invalid raw portal handler classpath entry: $entry"
                }
                Path.of(entry)
            }
        return RawPortalClasspathValidation.validateHandlerClasspathForWorker(paths, containmentPolicy)
    }

    private fun loadAndInstantiateHandler(
        className: String,
        loader: URLClassLoader,
    ): RawPortalHandler {
        val loaded = Class.forName(className, false, loader)
        require(loaded.classLoader === loader) {
            "raw portal handler must load from handlerClasspath: $className"
        }
        require(RawPortalHandler::class.java.isAssignableFrom(loaded)) {
            "raw portal class must implement RawPortalHandler: $className"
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
            "raw portal handler must be a public concrete top-level or static class: $className"
        }
        val constructor = loaded.getConstructor()
        return constructor.newInstance() as RawPortalHandler
    }

    private fun dispatchRaw(
        handler: RawPortalHandler,
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
        maxResponseBytes: Int,
    ): ByteArray {
        if (method != PortalInternalMethods.RAW_INVOKE) {
            throw PortalMalformedPayloadException("raw portal worker rejected unexpected method: $method")
        }
        val request = RawPortalProtocol.decodeRequest(payload)
        val response = handler.handle(request.toolId, request.payload, capabilities)
        if (response.size > maxResponseBytes) {
            throw PortalMalformedPayloadException(
                "raw portal handler response exceeds configured limit (${response.size} > $maxResponseBytes)",
            )
        }
        return response
    }
}
