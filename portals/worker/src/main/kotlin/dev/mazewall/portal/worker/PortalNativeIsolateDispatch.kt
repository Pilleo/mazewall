package dev.mazewall.portal.worker

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.wire.PortalMethod
import java.util.ServiceLoader

/**
 * Routes native worker RPCs through a fresh per-call [NativeIsolateExecutor] micro-heap
 * while keeping granted [Capability.ReadFd] ownership in the outer worker isolate.
 */
@MazewallInternal
public class PortalNativeIsolateDispatch internal constructor(
    private val executor: NativeIsolateExecutor,
) {
    internal fun dispatch(
        method: PortalMethod,
        payload: ByteArray,
        capabilities: List<Capability.ReadFd>,
        maxResponseBytes: Int,
    ): ByteArray {
        val rawFds = IntArray(capabilities.size)
        val outcome =
            borrowAllRawFds(capabilities, 0, rawFds) {
                executor.execute(method.wire, payload, rawFds, maxResponseBytes)
            }
        return when (outcome) {
            is NativeIsolateOutcome.Success -> {
                check(outcome.payload.size <= maxResponseBytes) {
                    "isolate response (${outcome.payload.size} bytes) exceeded maxResponseBytes ($maxResponseBytes)"
                }
                outcome.payload
            }
            is NativeIsolateOutcome.GuestFailure -> error(outcome.message)
            is NativeIsolateOutcome.Unsupported -> throw UnsupportedOperationException(outcome.reason)
            is NativeIsolateOutcome.UnknownMethod ->
                when (method) {
                    is PortalMethod.Generated ->
                        throw UnsupportedOperationException(
                            "generated portal method id=${outcome.methodWire} cannot run under --isolate-per-call " +
                                "without a registered NativeIsolateExecutor handling that method ID " +
                                "(outer-isolate PortalNativeDispatcher is never used as a fallback)",
                        )
                    PortalMethod.Echo,
                    PortalMethod.Checksum,
                    PortalMethod.Sleep,
                    -> error("unknown portal method ${outcome.methodWire}")
                }
        }
    }

    private fun <T> borrowAllRawFds(
        capabilities: List<Capability.ReadFd>,
        index: Int,
        rawFds: IntArray,
        block: () -> T,
    ): T {
        if (index == capabilities.size) {
            return block()
        }
        return capabilities[index].borrow { fd ->
            rawFds[index] = fd.value
            borrowAllRawFds(capabilities, index + 1, rawFds, block)
        }
    }

    @MazewallInternal
    public companion object {
        internal fun loadServiceProviders(): List<NativeIsolateExecutor> = ServiceLoader.load(NativeIsolateExecutor::class.java).toList()

        internal fun loadAvailable(loader: () -> List<NativeIsolateExecutor> = ::loadServiceProviders): NativeIsolateExecutor? = loader().firstOrNull { it.isAvailable() }

        internal fun requireAvailable(loader: () -> List<NativeIsolateExecutor> = ::loadServiceProviders): PortalNativeIsolateDispatch {
            val executor =
                loadAvailable(loader)
                    ?: error(
                        "--isolate-per-call requires a GraalVM Native Image runtime with a ServiceLoader-registered " +
                            "NativeIsolateExecutor handling each method ID",
                    )
            return PortalNativeIsolateDispatch(executor)
        }
    }
}
