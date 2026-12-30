package io.mazewall.portal.worker

import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PortalWorkerContainment
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.Capability
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path

/**
 * Dedicated GraalVM Native Image worker entrypoint enforcing inherited pre-exec Landlock
 * and strict W^X Seccomp (`allowMmapExec = false`).
 *
 * Speaks the identical FD-3 [PortalChannel] wire protocol using [PortalWorkerDriver] and
 * static built-in dispatch (no dynamic classloading).
 */
@MazewallInternal
public object PortalNativeWorkerMain {
    public const val READY: String = PortalWorkerMain.READY
    public const val EXPECTED_INHERITED_FD: Int = PortalWorkerInheritedFd.EXPECTED_RAW_FD
    public const val DEFAULT_IDLE_TIMEOUT_MS: Long = 30_000L

    private const val MIN_DUP_FD: Int = 4

    internal data class NativeWorkerConfig(
        val inheritedFd: Int,
        val maxRequestBytes: Int = PortalFrame.MAX_PAYLOAD,
        val maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
        val maxCapabilities: Int = PortalFrame.MAX_FDS,
        val idleTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS,
        val allowScratchWrites: Boolean = false,
        val isolatePerCall: Boolean = false,
        val landlockCanary: Path? = null,
        val auditCanary: Path? = null,
        val logSeccompDenials: Boolean = false,
        val maxOpenFiles: Int? = null,
    )

    /** Hook for test-only native worker entrypoints to handle negative probe wire IDs outside production ELFs. */
    @MazewallInternal
    public fun interface NativeExtraBuiltinDispatch {
        public fun dispatch(
            method: PortalMethod.Generated,
            payload: ByteArray,
            capabilities: List<Capability.ReadFd>,
        ): ByteArray
    }

    @JvmStatic
    public fun main(args: Array<String>) {
        runMain(args, extraBuiltinDispatch = null)
    }

    public fun runMain(
        args: Array<String>,
        extraBuiltinDispatch: NativeExtraBuiltinDispatch? = null,
        rejectOuterDispatcherWithIsolatePerCall: Boolean = false,
    ) {
        PortalWorkerBootstrapShell.runWithHalt("native portal worker failed") { onChannel ->
            runWorker(args, extraBuiltinDispatch, rejectOuterDispatcherWithIsolatePerCall, onChannel)
        }
    }

    internal fun hardenProcessStartup(
        engine: NativeEngine,
        maxOpenFiles: Int? = null,
    ) {
        PortalWorkerOpenFiles.disableCoreDumps(engine)
        val _ = PortalWorkerOpenFiles.applyLimit(maxOpenFiles, engine)
    }

    internal fun verifyAuditCanary(
        path: Path,
        readProbe: (Path) -> Unit = { target -> Files.newInputStream(target).use { it.read() } },
    ) {
        try {
            readProbe(path)
        } catch (_: AccessDeniedException) {
            return
        }
        error("Portal audit canary unexpectedly readable")
    }

    private fun runWorker(
        args: Array<String>,
        extraBuiltinDispatch: NativeExtraBuiltinDispatch?,
        rejectOuterDispatcherWithIsolatePerCall: Boolean,
        onChannel: (PortalChannel) -> Unit,
    ) {
        val config = parseArgs(args)
        val isolateDispatch =
            validateConfig(
                config = config,
                rejectOuterDispatcherWithIsolatePerCall = rejectOuterDispatcherWithIsolatePerCall,
            )
        val engine = LinuxNative.snapshot()
        hardenProcessStartup(engine, config.maxOpenFiles)
        val sockets = RealSocketManager
        // Adopt FD 3 and configure O_NONBLOCK before installing TSYNC Seccomp (which denies fcntl(F_SETFL)).
        val connected = SeqpacketSocket.adoptInheritedStream(engine, config.inheritedFd, MIN_DUP_FD)
        val channel = PortalWorkerBootstrapShell.openChannel(connected, sockets, onChannel)
        channel.configureTransportBounds(
            sendPayloadLimit = config.maxResponseBytes,
            receivePayloadLimit = config.maxRequestBytes,
            capabilityLimit = config.maxCapabilities,
        )
        val receiptLifetime = PortalWorkerProcessReceiptLifetime()
        val receipt =
            PortalWorkerContainment.installOnPreExecLandlockedDedicatedProcess(
                probeCanary = config.landlockCanary,
                allowScratchFsWrites = config.allowScratchWrites,
                allowMmapExec = false,
                logSeccompDenials = config.logSeccompDenials,
            )
        verifyContainmentReceipt(receipt, receiptLifetime, config.allowScratchWrites)
        config.auditCanary?.let(::verifyAuditCanary)
        val dispatcher = createDispatcher(config.maxResponseBytes, engine, isolateDispatch, extraBuiltinDispatch)
        val driver = PortalWorkerDriver(ChannelWorkerTransport(channel, config.idleTimeoutMs), dispatcher, maxConcurrency = 1)
        PortalWorkerBootstrapShell.withWatchdog(channel) {
            PortalWorkerBootstrapShell.publishStdoutReady(READY, "native portal worker")
            driver.run()
        }
    }

    internal fun validateConfig(
        config: NativeWorkerConfig,
        rejectOuterDispatcherWithIsolatePerCall: Boolean = false,
        isolateProviderLoader: () -> List<NativeIsolateExecutor> = PortalNativeIsolateDispatch::loadServiceProviders,
    ): PortalNativeIsolateDispatch? =
        if (config.isolatePerCall) {
            if (rejectOuterDispatcherWithIsolatePerCall) {
                throw UnsupportedOperationException(
                    "--isolate-per-call is not supported with PortalNativeWorker.run(args, dispatcher): " +
                        "an outer-isolate PortalNativeDispatcher cannot run inside a child GraalVM Isolate; " +
                        "isolatePerCall requires a ServiceLoader-registered NativeIsolateExecutor handling each method ID " +
                        "(or leave isolatePerCall = false and use PortalRecyclePolicy.OneShot for fresh-process isolation)",
                )
            }
            PortalNativeIsolateDispatch.requireAvailable(isolateProviderLoader)
        } else {
            null
        }

    internal fun verifyContainmentReceipt(
        receipt: io.mazewall.enforcer.api.PreExecWorkerContainmentReceipt,
        receiptLifetime: PortalWorkerProcessReceiptLifetime,
        allowScratchWrites: Boolean,
    ) {
        val installation = receipt.installationReceipt
        val _ = installation.requireInstalled()
        installation.failure?.let { throw it }
        validateReceiptFlags(
            fallback = installation.fallback,
            processWide = installation.processWide,
            landlockApplied = installation.landlockApplied,
            progress = installation.progress,
        )
        verifyExpectedPolicy(installation.requestedPolicy, allowScratchWrites)
        if (receipt.signalScopedByLandlock) {
            val _ = installation.requireProcessWideSignalIsolation()
        }
        receiptLifetime.retain(installation)
    }

    internal fun validateReceiptFlags(
        fallback: Platform.FallbackBehavior,
        processWide: Boolean,
        landlockApplied: Boolean,
        progress: io.mazewall.enforcer.api.InstallationProgress?,
    ) {
        check(fallback == Platform.FallbackBehavior.FAIL) {
            "native worker receipt forbids fallback"
        }
        check(
            processWide &&
                landlockApplied &&
                progress?.processWide == true &&
                progress.seccompApplied &&
                progress.landlockApplied,
        ) {
            "native worker requires newly installed process-wide Seccomp and filesystem containment"
        }
    }

    internal fun verifyExpectedPolicy(
        requestedPolicy: io.mazewall.enforcer.api.PolicyDefinition<*>,
        allowScratchWrites: Boolean,
    ) {
        val expectedPolicy =
            PortalWorkerContainment.expectedWorkerPolicy(
                allowScratchFsWrites = allowScratchWrites,
                allowMmapExec = false,
            )
        check(requestedPolicy == expectedPolicy) {
            "installed native worker policy does not match strict W^X baseline"
        }
    }

    internal fun createDispatcher(
        maxResponseBytes: Int,
        engine: NativeEngine = LinuxNative.snapshot(),
        isolateDispatch: PortalNativeIsolateDispatch? = null,
        extraBuiltinDispatch: NativeExtraBuiltinDispatch? = null,
    ): PortalWorkerDispatcher =
        PortalWorkerDispatcher { method, payload, fds ->
            PortalRequestWriter.withReplyLimit(maxResponseBytes) {
                if (isolateDispatch != null) {
                    isolateDispatch.dispatch(method, payload, fds, maxResponseBytes)
                } else {
                    dispatchBuiltin(method, payload, fds, engine, extraBuiltinDispatch)
                }
            }
        }

    internal fun writeBestEffortError(failure: Throwable) {
        PortalWorkerBootstrapShell.writeBestEffortError("native portal worker failed", failure)
    }

    internal fun parseArgs(args: Array<String>): NativeWorkerConfig {
        var inheritedFd: Int? = null
        var maxRequestBytes = PortalFrame.MAX_PAYLOAD
        var maxResponseBytes = PortalFrame.MAX_PAYLOAD
        var maxCapabilities = PortalFrame.MAX_FDS
        var idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS
        var allowScratchWrites = false
        var isolatePerCall = false
        var landlockCanary: Path? = null
        var auditCanary: Path? = null
        var logSeccompDenials = false
        var maxOpenFiles: Int? = null
        val seenFlags = mutableSetOf<String>()

        var index = 0
        while (index < args.size) {
            val flag = args[index]
            require(seenFlags.add(flag)) { "duplicate flag: $flag" }
            when (flag) {
                "--inherited-fd" -> {
                    val raw = requireFlagValue(args, index, flag)
                    inheritedFd = parseBoundedInt(raw, flag, EXPECTED_INHERITED_FD, EXPECTED_INHERITED_FD)
                    index += 2
                }
                "--max-request-bytes" -> {
                    maxRequestBytes = parseBoundedInt(requireFlagValue(args, index, flag), flag, 1, PortalFrame.MAX_PAYLOAD)
                    index += 2
                }
                "--max-response-bytes" -> {
                    maxResponseBytes = parseBoundedInt(requireFlagValue(args, index, flag), flag, 1, PortalFrame.MAX_PAYLOAD)
                    index += 2
                }
                "--max-capabilities" -> {
                    maxCapabilities = parseBoundedInt(requireFlagValue(args, index, flag), flag, 0, PortalFrame.MAX_FDS)
                    index += 2
                }
                "--idle-timeout-ms" -> {
                    val raw = requireFlagValue(args, index, flag)
                    val parsed = raw.toLongOrNull() ?: throw IllegalArgumentException("invalid $flag value: '$raw'")
                    require(parsed > 0L) { "$flag must be positive: $parsed" }
                    idleTimeoutMs = parsed
                    index += 2
                }
                "--landlock-canary" -> {
                    landlockCanary = parseCanaryPath(requireFlagValue(args, index, flag), flag)
                    index += 2
                }
                "--audit-canary" -> {
                    auditCanary = parseCanaryPath(requireFlagValue(args, index, flag), flag)
                    index += 2
                }
                "--log-seccomp-denials" -> {
                    logSeccompDenials = true
                    index += 1
                }
                "--max-open-files" -> {
                    maxOpenFiles = parseBoundedInt(requireFlagValue(args, index, flag), flag, 1, Int.MAX_VALUE)
                    index += 2
                }
                "--allow-scratch-writes" -> {
                    allowScratchWrites = true
                    index += 1
                }
                "--isolate-per-call" -> {
                    isolatePerCall = true
                    index += 1
                }
                else -> throw IllegalArgumentException("unknown flag: $flag")
            }
        }
        val fd = requireNotNull(inheritedFd) { "missing required --inherited-fd $EXPECTED_INHERITED_FD" }
        return NativeWorkerConfig(
            inheritedFd = fd,
            maxRequestBytes = maxRequestBytes,
            maxResponseBytes = maxResponseBytes,
            maxCapabilities = maxCapabilities,
            idleTimeoutMs = idleTimeoutMs,
            allowScratchWrites = allowScratchWrites,
            isolatePerCall = isolatePerCall,
            landlockCanary = landlockCanary,
            auditCanary = auditCanary,
            logSeccompDenials = logSeccompDenials,
            maxOpenFiles = maxOpenFiles,
        )
    }

    private fun parseCanaryPath(
        raw: String,
        flag: String,
    ): Path {
        require(raw.isNotEmpty() && !raw.startsWith("--")) { "invalid $flag path: '$raw'" }
        return Path.of(raw)
    }

    internal fun dispatchBuiltin(
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
        engine: NativeEngine = LinuxNative.snapshot(),
        extraBuiltinDispatch: NativeExtraBuiltinDispatch? = null,
    ): ByteArray =
        when (method) {
            PortalMethod.Echo,
            PortalMethod.Checksum,
            PortalMethod.Sleep,
            -> PortalBuiltinDispatch.handle(method, payload, capabilities, engine)
            is PortalMethod.Generated ->
                extraBuiltinDispatch?.dispatch(method, payload, capabilities) ?: throw UnknownPortalMethod(method)
        }

    private fun requireFlagValue(
        args: Array<String>,
        index: Int,
        flag: String,
    ): String {
        val value = args.getOrNull(index + 1) ?: throw IllegalArgumentException("missing value for $flag")
        return value
    }

    private fun parseBoundedInt(
        raw: String,
        flag: String,
        min: Int,
        max: Int,
    ): Int {
        val parsed = raw.toIntOrNull() ?: throw IllegalArgumentException("invalid $flag value: '$raw'")
        require(parsed in min..max) { "$flag must be in $min..$max: $parsed" }
        return parsed
    }

    internal fun expectedWxErrno(): Int = NativeConstants.EPERM
}
