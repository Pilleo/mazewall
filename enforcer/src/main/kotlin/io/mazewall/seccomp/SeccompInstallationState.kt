package io.mazewall.seccomp
import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.CompiledSandbox
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch

/**
 * States representing the progress of a Seccomp program installation.
 *
 * Strength order: Uninitialized (0) < Failed (1) < FilterBuilt (2) <
 * PrivilegesLocked (3) < SystemCallApplied/FallbackPrctlApplied (4) < Verified (5).
 * State merges retain the stronger state; the equal applied states retain the first operand.
 */
@MazewallInternal
public sealed interface SeccompInstallationState {
    public val rank: Int

    /** The Seccomp installation process has not started. */
    @MazewallInternal
    public data object Uninitialized : SeccompInstallationState {
        override val rank: Int = 0

        internal fun buildFilter(
            arena: NativeArena,
            sandbox: CompiledSandbox<*>,
            native: NativeEngine = LinuxNative.snapshot(),
        ): FilterBuilt {
            val filters = sandbox.compiledFilters
            val prog = with(arena) { native.memory.newSockFProg(filters) }
            return FilterBuilt(prog)
        }
    }

    /** The BPF program filter has been successfully constructed in memory. */
    @MazewallInternal
    public data class FilterBuilt(
        public val program: ManagedSegment,
    ) : SeccompInstallationState {
        override val rank: Int = 2

        public fun lockPrivileges(
            native: NativeEngine = LinuxNative.snapshot(),
            isLinux: Boolean = SeccompPlatformProbe.isLinux(),
        ): PrivilegesLocked {
            requirePlatformThread()
            if (!isLinux) throw UnsupportedOperationException("Mazewall requires Linux for kernel-level containment.")
            PureJavaBpfEngine.lockNoNewPrivileges(native)
            return PrivilegesLocked(program)
        }
    }

    /** The thread or process has set `no_new_privs`. */
    @MazewallInternal
    public data class PrivilegesLocked(
        public val program: ManagedSegment,
    ) : SeccompInstallationState {
        override val rank: Int = 3

        public fun applyFilter(
            arch: Arch,
            useTsync: Boolean,
            native: NativeEngine = LinuxNative.snapshot(),
        ): FilterApplied {
            val mode = if (useTsync) SeccompInstallMode.ProcessWideTsync else SeccompInstallMode.ThreadLocal
            return PureJavaBpfEngine.installFilter(arch, program, mode, native)
        }
    }

    /** Common interface for applied filter states. */
    @MazewallInternal
    public sealed interface FilterApplied : SeccompInstallationState {
        public fun verify(
            definition: PolicyDefinition<*>,
            native: NativeEngine = LinuxNative.snapshot(),
        ): Verified {
            PureJavaBpfEngine.verifyInstallation(definition, native)
            return Verified
        }
    }

    /** The Seccomp filter was successfully applied via the modern `seccomp(2)` syscall. */
    @MazewallInternal
    public data object SystemCallApplied : FilterApplied {
        override val rank: Int = 4
    }

    /** The Seccomp filter was successfully applied via the fallback `prctl(2)` command. */
    @MazewallInternal
    public data object FallbackPrctlApplied : FilterApplied {
        override val rank: Int = 4
    }

    /** The Seccomp installation was verified successfully. */
    @MazewallInternal
    public data object Verified : SeccompInstallationState {
        override val rank: Int = 5
    }

    /** The installation process failed at a specific step. */
    @MazewallInternal
    public data class Failed(
        public val step: String,
        public val errno: Int,
        public val error: Throwable,
    ) : SeccompInstallationState {
        override val rank: Int = 1
    }
}
