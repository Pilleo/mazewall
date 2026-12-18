package io.mazewall.portal.worker

import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalFrame
import io.mazewall.portal.PortalInternalMethods
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalMeasurementBudget
import io.mazewall.portal.PortalMethod
import io.mazewall.portal.PortalServiceManifestCatalog
import io.mazewall.portal.PortalWorkerGeneration
import io.mazewall.portal.RawPortalHandler
import io.mazewall.portal.RawPortalProtocol
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.LinkOption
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
            "--worker-group" !in args &&
                "--worker-bundle" !in args &&
                "--isolated-launch-id" !in args,
        ) {
            "raw portal worker cannot be combined with generated worker flags"
        }
        val handlerClassName = requireOptionValue(args, RawPortalProtocol.RAW_HANDLER_ARG)
        RawPortalProtocol.validateHandlerClassName(handlerClassName)
        val rawClasspath = requireOptionValue(args, RawPortalProtocol.RAW_CLASSPATH_ARG)
        val handlerPaths = parseHandlerClasspath(rawClasspath)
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

    @Suppress("TooGenericExceptionCaught") // Must close the isolated URLClassLoader if handler loading/instantiation fails.
    fun createDispatcher(
        config: RawPortalWorkerConfig,
        parentLoader: ClassLoader,
    ): RawPortalDispatcherHandle {
        val urls = config.handlerClasspath.map { it.toUri().toURL() }.toTypedArray()
        val loader = URLClassLoader(urls, parentLoader)
        try {
            val handler = loadAndInstantiateHandler(config.handlerClassName, loader)
            val dispatcher = PortalWorkerDispatcher { method, payload, capabilities ->
                dispatchRaw(handler, method, payload, capabilities)
            }
            return RawPortalDispatcherHandle(dispatcher, AutoCloseable { loader.close() })
        } catch (failure: Throwable) {
            val closeFailure = runCatching { loader.close() }.exceptionOrNull()
            throw closeFailure?.let { CleanupFailures.merge(failure, it) } ?: failure
        }
    }

    private fun requireOptionValue(
        args: Array<String>,
        flag: String,
    ): String {
        val index = args.indexOf(flag)
        val value = args.getOrNull(index + 1)
        require(!value.isNullOrEmpty() && !value.startsWith("--")) {
            "missing or invalid value for $flag"
        }
        return value
    }

    private fun parseHandlerClasspath(rawClasspath: String): List<Path> {
        require(rawClasspath.isNotBlank() && rawClasspath.length <= PortalMeasurementBudget.MAX_CLASSPATH_CHARS) {
            "raw portal handler classpath exceeds bounds"
        }
        val entries = rawClasspath.split(File.pathSeparatorChar)
        require(entries.size in 1..PortalMeasurementBudget.MAX_CLASSPATH_ENTRIES) {
            "raw portal handler classpath entry count out of bounds"
        }
        val seen = LinkedHashSet<Path>(entries.size)
        val validated = ArrayList<Path>(entries.size)
        for (entry in entries) {
            require(
                entry.isNotBlank() &&
                    '*' !in entry &&
                    '\r' !in entry &&
                    '\n' !in entry &&
                    '\u0000' !in entry,
            ) {
                "invalid raw portal handler classpath entry: $entry"
            }
            val normalized = Path.of(entry).toAbsolutePath().normalize()
            require(normalized.fileName?.toString()?.endsWith(".jar", ignoreCase = true) == true) {
                "raw portal handler entry must be a .jar file: $normalized"
            }
            require(Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
                "raw portal handler entry must be a regular file: $normalized"
            }
            require(seen.add(normalized)) {
                "duplicate raw portal handler classpath entry: $normalized"
            }
            validated.add(normalized)
        }
        return validated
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
    ): ByteArray {
        if (method != PortalInternalMethods.RAW_INVOKE) {
            throw PortalMalformedPayloadException("raw portal worker rejected unexpected method: $method")
        }
        val request = RawPortalProtocol.decodeRequest(payload)
        val response = handler.handle(request.toolId, request.payload, capabilities)
        if (response.size > PortalFrame.MAX_PAYLOAD) {
            throw PortalMalformedPayloadException(
                "raw portal handler response exceeds protocol limit (${response.size} > ${PortalFrame.MAX_PAYLOAD})",
            )
        }
        return response
    }
}
