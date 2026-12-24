package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import java.util.function.IntConsumer

/**
 * Policy applied when an external supervisor daemon exits unexpectedly.
 *
 * When a `USER_NOTIF` listener FD closes, Linux wakes blocked tracees with `-ENOSYS`.
 * [BpfFilter][io.mazewall.enforcer.internal.seccomp.BpfFilter] enforces syscall-alias symmetry so
 * glibc fallback syscalls cannot fail open, and [QuarantineAndFailClosed] marks all active
 * supervised installations unusable without halting the host JVM.
 */
public sealed interface SupervisorDeathPolicy {
    /** Default: quarantine all active supervised installations and keep the host JVM alive. */
    public data object QuarantineAndFailClosed : SupervisorDeathPolicy

    /** Opt-in: halt the host JVM immediately via `Runtime.getRuntime().halt(exitCode)`. */
    public data class HaltJvm(
        public val exitCode: Int = 1,
    ) : SupervisorDeathPolicy {
        public companion object {
            @JvmField
            public val DEFAULT: HaltJvm = HaltJvm(1)
        }
    }

    /** Custom host callback invoked with the daemon exit code after active installations are quarantined. */
    public class Custom(
        public val handler: IntConsumer,
    ) : SupervisorDeathPolicy
}

/**
 * Starts the external supervisor required by thread-scoped stacktrace-scoped policies.
 *
 * Call this before installing a process-wide policy when the same JVM will later install a
 * thread-scoped policy with [StacktraceScopingPolicy]. The supervisor is an implementation
 * detail; this method intentionally exposes no daemon, descriptor, or protocol state.
 */
public object Supervision {
    /** Starts external supervision without exposing daemon state or protocol types. */
    @JvmStatic
    public fun prepareSupervisor() {
        val _ = SupervisorDaemonManager.getInstance().getOrSpawnSharedDaemon()
    }

    /** Configures the policy executed if the shared supervisor daemon exits unexpectedly. */
    @JvmStatic
    public fun configureDeathPolicy(policy: SupervisorDeathPolicy) {
        SupervisorDaemonManager.getInstance().setDeathPolicy(policy)
    }

    /** Returns the currently configured supervisor death policy. */
    @JvmStatic
    public fun currentDeathPolicy(): SupervisorDeathPolicy = SupervisorDaemonManager.getInstance().currentDeathPolicy()
}
