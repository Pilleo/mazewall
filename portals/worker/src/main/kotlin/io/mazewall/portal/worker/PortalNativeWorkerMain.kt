package io.mazewall.portal.worker

import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PortalWorkerContainment
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.MmapFlags
import io.mazewall.platform.lifecycle.MmapProt
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import io.mazewall.portal.Capability
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalSeqpacketBridge
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean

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
    public const val MMAP_WX_PROBE_METHOD_ID: Int = 9_001

    private const val MIN_DUP_FD: Int = 4
    private const val MAX_REJECTION_MESSAGE_CHARS: Int = 1024
    private const val PROT_READ: Int = 0x1
    private const val PROT_EXEC: Int = 0x4
    private const val MAP_PRIVATE: Int = 0x02
    private const val MAP_ANONYMOUS: Int = 0x20
    private const val PROBE_PAGE_BYTES: Long = 4096L

    internal data class NativeWorkerConfig(
        val inheritedFd: Int,
        val maxRequestBytes: Int = PortalFrame.MAX_PAYLOAD,
        val maxResponseBytes: Int = PortalFrame.MAX_PAYLOAD,
        val maxCapabilities: Int = PortalFrame.MAX_FDS,
        val idleTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS,
        val allowScratchWrites: Boolean = false,
        val isolatePerCall: Boolean = false,
        val landlockCanary: Path? = null,
    )

    // SUPPRESSION-RATIONALE: [worker-boundary] Top-level native worker entrypoint catches any Throwable before halting with exit code 1 so no failure escapes to the host.
    @Suppress("TooGenericExceptionCaught")
    @JvmStatic
    public fun main(args: Array<String>) {
        var exitCode = 0
        var activeChannel: PortalChannel? = null
        try {
            runWorker(args) { activeChannel = it }
        } catch (failure: Throwable) {
            exitCode = 1
            writeBestEffortError(failure)
        } finally {
            haltAfterCleanup(activeChannel, exitCode)
        }
    }

    private fun runWorker(
        args: Array<String>,
        onChannel: (PortalChannel) -> Unit,
    ) {
        val config = parseArgs(args)
        val isolateDispatch = validateConfig(config)
        val engine = LinuxNative.snapshot()
        val sockets = RealSocketManager
        // Adopt FD 3 and configure O_NONBLOCK before installing TSYNC Seccomp (which denies fcntl(F_SETFL)).
        val connected = PortalSeqpacketBridge.adoptInheritedStream(engine, config.inheritedFd, MIN_DUP_FD)
        val channel =
            ResourceRetirement
                .runWithRollback(
                    action = { PortalChannel(connected, sockets, useEpollWait = false) },
                    rollback = { sockets.close(connected) },
                ).also(onChannel)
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
            )
        verifyContainmentReceipt(receipt, receiptLifetime, config.allowScratchWrites)
        val dispatcher = createDispatcher(config.maxResponseBytes, engine, isolateDispatch)
        val driver = PortalWorkerDriver(ChannelWorkerTransport(channel, config.idleTimeoutMs), dispatcher, maxConcurrency = 1)
        val watchdogActive = AtomicBoolean(true)
        var watchdog: Thread? = null
        try {
            watchdog = PortalBrokerWatchdog.start(channel, watchdogActive)
            println(READY)
            System.out.flush()
            check(!System.out.checkError()) { "native portal worker readiness publication failed" }
            driver.run()
        } finally {
            watchdogActive.set(false)
            watchdog?.interrupt()
        }
    }

    internal fun validateConfig(
        config: NativeWorkerConfig,
        isolateProviderLoader: () -> List<NativeIsolateExecutor> = PortalNativeIsolateDispatch::loadServiceProviders,
    ): PortalNativeIsolateDispatch? =
        if (config.isolatePerCall) {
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
    ): PortalWorkerDispatcher =
        PortalWorkerDispatcher { method, payload, fds ->
            PortalRequestWriter.withReplyLimit(maxResponseBytes) {
                if (isolateDispatch != null) {
                    isolateDispatch.dispatch(method, payload, fds, maxResponseBytes)
                } else {
                    dispatchBuiltin(method, payload, fds, engine)
                }
            }
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Best-effort stderr diagnostic before halting must not mask the primary failure exit code.
    @Suppress("TooGenericExceptionCaught")
    internal fun writeBestEffortError(failure: Throwable) {
        try {
            System.err.println(
                "native portal worker failed: ${failure.message?.take(MAX_REJECTION_MESSAGE_CHARS) ?: failure.javaClass.name}",
            )
            System.err.flush()
        } catch (_: Throwable) {
            // Best-effort diagnostic only before halting the worker process.
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Proceed directly to halt regardless of poller cleanup state.
    @Suppress("TooGenericExceptionCaught")
    private fun haltAfterCleanup(
        activeChannel: PortalChannel?,
        exitCode: Int,
    ) {
        try {
            activeChannel?.stopPollerForHalt()
        } catch (_: Throwable) {
            // Proceed directly to halt regardless of poller cleanup state.
        } finally {
            Runtime.getRuntime().halt(exitCode)
        }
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
                    val raw = requireFlagValue(args, index, flag)
                    require(raw.isNotEmpty() && !raw.startsWith("--")) { "invalid --landlock-canary path: '$raw'" }
                    landlockCanary = Path.of(raw)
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
        )
    }

    internal fun dispatchBuiltin(
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
        engine: NativeEngine = LinuxNative.snapshot(),
    ): ByteArray =
        when (method) {
            PortalMethod.Echo,
            PortalMethod.Checksum,
            PortalMethod.Sleep,
            -> PortalBuiltinDispatch.handle(method, payload, capabilities, engine)
            is PortalMethod.Generated -> {
                if (method.wire == MMAP_WX_PROBE_METHOD_ID) {
                    probeMmapWxErrno(engine)
                } else {
                    throw UnknownPortalMethod(method)
                }
            }
        }

    public fun probeMmapWxErrno(engine: NativeEngine): ByteArray {
        val errno =
            when (
                val result =
                    engine.fileSystem.mmap(
                        addr = 0L,
                        length = PROBE_PAGE_BYTES,
                        prot = MmapProt(PROT_READ or PROT_EXEC),
                        flags = MmapFlags(MAP_PRIVATE or MAP_ANONYMOUS),
                        fd = FileDescriptor.ANON,
                        offset = 0L,
                    )
            ) {
                is LinuxNative.SyscallResult.Success -> {
                    val munmapNr = Syscall.MUNMAP.numberFor(Arch.current()).toLong()
                    val _ =
                        engine.raw.syscall(
                            munmapNr,
                            NativeArg.LongArg(result.value),
                            NativeArg.LongArg(PROBE_PAGE_BYTES),
                        )
                    0
                }
                is LinuxNative.SyscallResult.Error<*> -> result.errno
            }
        return ByteBuffer
            .allocate(Int.SIZE_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(errno)
            .array()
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
