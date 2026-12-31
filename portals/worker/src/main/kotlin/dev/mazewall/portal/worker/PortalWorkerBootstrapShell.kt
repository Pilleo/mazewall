package dev.mazewall.portal.worker

import dev.mazewall.enforcer.api.InstallationReceipt
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.spi.PortalChannel
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shared process-lifecycle, `PortalChannel` ownership, receipt verification, watchdog,
 * readiness publication, and fail-closed `Runtime.halt` shell for [PortalWorkerMain]
 * and [PortalNativeWorkerMain].
 */
internal object PortalWorkerBootstrapShell {
    const val MAX_REJECTION_MESSAGE_CHARS: Int = 1024
    private const val MAX_CAUSE_CHAIN_DEPTH: Int = 4

    /**
     * Runs [body] inside a worker process boundary that catches any [Throwable], emits a
     * best-effort diagnostic to stderr under [failurePrefix], stops any active channel
     * poller, and unconditionally halts the process with exit code 0 or 1.
     *
     * SUPPRESSION-RATIONALE: [process-exit-boundary] Any uncaught worker Throwable must map to halt(1) so non-daemon guest threads or hung shutdown hooks cannot keep the worker alive.
     */
    @Suppress("TooGenericExceptionCaught")
    fun runWithHalt(
        failurePrefix: String,
        body: (onChannel: (PortalChannel) -> Unit) -> Unit,
    ) {
        var exitCode = 0
        var activeChannel: PortalChannel? = null
        try {
            body { activeChannel = it }
        } catch (failure: Error) {
            exitCode = 1
            writeBestEffortError(failurePrefix, failure)
            Runtime.getRuntime().halt(1)
        } catch (failure: Exception) {
            exitCode = 1
            writeBestEffortError(failurePrefix, failure)
        } finally {
            haltAfterCleanup(activeChannel, exitCode)
        }
    }

    /** Wraps [connected] in a [PortalChannel], closing the descriptor if construction fails. */
    fun openChannel(
        connected: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        sockets: RealSocketManager = RealSocketManager,
        onChannel: (PortalChannel) -> Unit = {},
    ): PortalChannel =
        ResourceRetirement
            .runWithRollback(
                action = { PortalChannel(connected, sockets, useEpollWait = false) },
                rollback = { sockets.close(connected) },
            ).also(onChannel)

    /** Validates mandatory fail-closed worker containment invariants on [receipt]. */
    fun verifyInstallationReceipt(
        receipt: InstallationReceipt,
        roleLabel: String,
        expectedPolicy: PolicyDefinition<*>?,
        requireLandlockSignalScope: Boolean,
        requireLandlock: Boolean = true,
    ) {
        val _ = receipt.requireInstalled()
        receipt.failure?.let { throw it }
        check(receipt.fallback == Platform.FallbackBehavior.FAIL) {
            "$roleLabel receipt forbids fallback"
        }
        val landlockOk =
            if (requireLandlock) {
                receipt.landlockApplied && receipt.progress?.landlockApplied == true
            } else {
                !receipt.landlockApplied && receipt.progress?.landlockApplied == false
            }
        check(
            receipt.processWide &&
                landlockOk &&
                receipt.progress?.processWide == true &&
                receipt.progress?.seccompApplied == true,
        ) {
            if (requireLandlock) {
                "$roleLabel requires newly installed process-wide Seccomp and filesystem containment"
            } else {
                "$roleLabel requires newly installed process-wide Seccomp containment without Landlock"
            }
        }
        if (expectedPolicy != null) {
            check(receipt.requestedPolicy == expectedPolicy) {
                "installed $roleLabel policy does not match static baseline"
            }
            if (requireLandlock && requireLandlockSignalScope) {
                val _ = receipt.requireProcessWideSignalIsolation()
            }
        }
    }

    /** Emits [readyMarker] on stdout and fails closed if stdout reports an error. */
    fun publishStdoutReady(
        readyMarker: String,
        roleLabel: String,
    ) {
        println(readyMarker)
        System.out.flush()
        check(!System.out.checkError()) { "$roleLabel readiness publication failed" }
    }

    /** Runs [action] with an active [PortalBrokerWatchdog] that is stopped and interrupted on exit. */
    fun withWatchdog(
        channel: PortalChannel,
        action: () -> Unit,
    ) {
        val watchdogActive = AtomicBoolean(true)
        var watchdog: Thread? = null
        ResourceRetirement.runWithCleanup(
            action = {
                watchdog = PortalBrokerWatchdog.start(channel, watchdogActive)
                action()
            },
            cleanup = {
                watchdogActive.set(false)
                watchdog?.interrupt()
            },
        )
    }

    /** Formats a cycle-safe bounded cause chain suitable for single-line stderr reporting. */
    fun formatFailureMessage(failure: Throwable): String {
        val parts = mutableListOf<String>()
        val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var current: Throwable? = failure
        while (current != null && parts.size < MAX_CAUSE_CHAIN_DEPTH && visited.add(current)) {
            val detail = current.message?.takeIf(String::isNotBlank)
            parts += if (detail == null) current.javaClass.name else "${current.javaClass.name}: $detail"
            current = current.cause
        }
        return parts.joinToString(" -> ").take(MAX_REJECTION_MESSAGE_CHARS)
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Best-effort stderr diagnostic before halting must not mask the primary failure exit code.
    @Suppress("TooGenericExceptionCaught")
    fun writeBestEffortError(
        prefix: String,
        failure: Throwable,
    ) {
        try {
            System.err.println("$prefix: ${formatFailureMessage(failure)}")
            System.err.flush()
        } catch (ignored: Error) {
            throw ignored
        } catch (_: Exception) {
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
            Runtime.getRuntime().halt(exitCode)
        } finally {
            Runtime.getRuntime().halt(exitCode)
        }
    }
}
