package dev.mazewall.portal.worker

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PortalWorkerContainment
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.Capability
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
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
        val expectedSchemaFingerprint: String? = null,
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
        compiledSchemaFingerprint: String? = null,
    ) {
        PortalWorkerBootstrapShell.runWithHalt("native portal worker failed") { onChannel ->
            runWorker(args, extraBuiltinDispatch, rejectOuterDispatcherWithIsolatePerCall, compiledSchemaFingerprint, onChannel)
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
        compiledSchemaFingerprint: String?,
        onChannel: (PortalChannel) -> Unit,
    ) {
        val config = parseArgs(args)
        val isolateDispatch =
            validateConfig(
                config = config,
                rejectOuterDispatcherWithIsolatePerCall = rejectOuterDispatcherWithIsolatePerCall,
                compiledSchemaFingerprint = compiledSchemaFingerprint,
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
        compiledSchemaFingerprint: String? = null,
        isolateProviderLoader: () -> List<NativeIsolateExecutor> = PortalNativeIsolateDispatch::loadServiceProviders,
    ): PortalNativeIsolateDispatch? {
        if (compiledSchemaFingerprint != null) {
            require(PortalWireSchema.isValidFingerprint(compiledSchemaFingerprint)) {
                "invalid compiled schema fingerprint (expected sha256:<64 lowercase hex>): '$compiledSchemaFingerprint'"
            }
        }
        val expected = config.expectedSchemaFingerprint
        if (expected != null && compiledSchemaFingerprint != null) {
            check(expected == compiledSchemaFingerprint) {
                "portal schema fingerprint mismatch: host expected $expected, " +
                    "native worker binary compiled $compiledSchemaFingerprint " +
                    "(rebuild the native worker binary against the current contract)"
            }
        }
        return if (config.isolatePerCall) {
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
    }

    internal fun verifyContainmentReceipt(
        receipt: dev.mazewall.enforcer.api.PreExecWorkerContainmentReceipt,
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
        progress: dev.mazewall.enforcer.api.InstallationProgress?,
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
        requestedPolicy: dev.mazewall.enforcer.api.PolicyDefinition<*>,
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

    private class MutableNativeWorkerArgs {
        var inheritedFd: Int? = null
        var maxRequestBytes: Int = PortalFrame.MAX_PAYLOAD
        var maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD
        var maxCapabilities: Int = PortalFrame.MAX_FDS
        var idleTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS
        var allowScratchWrites: Boolean = false
        var isolatePerCall: Boolean = false
        var landlockCanary: Path? = null
        var auditCanary: Path? = null
        var logSeccompDenials: Boolean = false
        var maxOpenFiles: Int? = null
        var expectedSchemaFingerprint: String? = null

        fun toConfig(): NativeWorkerConfig {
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
                expectedSchemaFingerprint = expectedSchemaFingerprint,
            )
        }
    }

    internal fun parseArgs(args: Array<String>): NativeWorkerConfig {
        val state = MutableNativeWorkerArgs()
        val seenFlags = mutableSetOf<String>()
        var index = 0
        while (index < args.size) {
            val flag = args[index]
            require(seenFlags.add(flag)) { "duplicate flag: $flag" }
            index += parseBooleanFlag(flag, state) ?: parseValueFlag(args, index, flag, state)
        }
        return state.toConfig()
    }

    private fun parseBooleanFlag(
        flag: String,
        state: MutableNativeWorkerArgs,
    ): Int? =
        when (flag) {
            "--log-seccomp-denials" -> {
                state.logSeccompDenials = true
                1
            }
            "--allow-scratch-writes" -> {
                state.allowScratchWrites = true
                1
            }
            "--isolate-per-call" -> {
                state.isolatePerCall = true
                1
            }
            else -> null
        }

    private fun parseValueFlag(
        args: Array<String>,
        index: Int,
        flag: String,
        state: MutableNativeWorkerArgs,
    ): Int {
        fun nextValue(): String = requireFlagValue(args, index, flag)
        when (flag) {
            "--inherited-fd" -> state.inheritedFd = parseBoundedInt(nextValue(), flag, EXPECTED_INHERITED_FD, EXPECTED_INHERITED_FD)
            "--max-request-bytes" -> state.maxRequestBytes = parseBoundedInt(nextValue(), flag, 1, PortalFrame.MAX_PAYLOAD)
            "--max-response-bytes" -> state.maxResponseBytes = parseBoundedInt(nextValue(), flag, 1, PortalFrame.MAX_PAYLOAD)
            "--max-capabilities" -> state.maxCapabilities = parseBoundedInt(nextValue(), flag, 0, PortalFrame.MAX_FDS)
            "--idle-timeout-ms" -> state.idleTimeoutMs = parsePositiveLong(nextValue(), flag)
            "--landlock-canary" -> state.landlockCanary = parseCanaryPath(nextValue(), flag)
            "--audit-canary" -> state.auditCanary = parseCanaryPath(nextValue(), flag)
            "--max-open-files" -> state.maxOpenFiles = parseBoundedInt(nextValue(), flag, 1, Int.MAX_VALUE)
            "--expected-schema-fingerprint" -> state.expectedSchemaFingerprint = parseExpectedSchemaFingerprint(nextValue(), flag)
            else -> throw IllegalArgumentException("unknown flag: $flag")
        }
        return 2
    }

    private fun parsePositiveLong(
        raw: String,
        flag: String,
    ): Long {
        val parsed = raw.toLongOrNull() ?: throw IllegalArgumentException("invalid $flag value: '$raw'")
        require(parsed > 0L) { "$flag must be positive: $parsed" }
        return parsed
    }

    private fun parseExpectedSchemaFingerprint(
        raw: String,
        flag: String,
    ): String {
        require(PortalWireSchema.isValidFingerprint(raw)) {
            "invalid $flag value (expected sha256:<64 lowercase hex>): '$raw'"
        }
        return raw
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
