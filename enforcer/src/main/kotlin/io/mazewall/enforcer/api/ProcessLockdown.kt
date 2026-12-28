package io.mazewall.enforcer.api

import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.landlock.LandlockWriteAllowlist
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.SyscallGroups
import io.mazewall.seccomp.ProcessFilterInstaller
import java.nio.file.Path
import java.util.Locale
import java.util.Objects

/**
 * Installs an irreversible, kernel-synchronized process baseline from a platform thread.
 *
 * When Landlock rules are configured via [builder] or [install], the installer executes an atomic
 * **Landlock-then-Seccomp** transaction under [ContainmentStateRegistry.withProcessWriteLock].
 */
public object ProcessLockdown {
    /**
     * Curated Linux process-wide presets for trusted startup.
     *
     * **Security warning:** [ELASTICSEARCH] and [OPENSEARCH] preserve exact upstream syscall parity
     * for compatibility only and do **not** block `io_uring`, `memfd_create`, namespaces, `bpf`, or
     * `userfaultfd`. Prefer [MAZEWALL] or compose additional restrictions via [builder].
     */
    public enum class Preset(
        /**
         * `true` when this preset exists only to match an upstream project's minimal syscall list
         * rather than Mazewall's hardened [MAZEWALL] baseline.
         */
        public val isUpstreamCompatibilityOnly: Boolean,
    ) {
        /**
         * Hardened Mazewall process baseline (folds the former `MAZEWALL_STRICT` preset).
         * Blocks `execve`/`execveat`, `fork`/`vfork`, `clone` (non-thread), namespaces,
         * `memfd_create`/`memfd_secret`, `userfaultfd`, `bpf`, `io_uring`, `ptrace`,
         * `process_vm_readv`/`process_vm_writev`, and `pidfd_getfd`.
         */
        MAZEWALL(isUpstreamCompatibilityOnly = false),

        /**
         * **SECURITY WARNING — upstream compatibility only.**
         * Matches Elasticsearch's exact Seccomp syscall filter: `{EXECVE, EXECVEAT, FORK, VFORK}`.
         * Leaves `io_uring`, `memfd_create`, `memfd_secret`, `unshare`, `setns`, `bpf`,
         * `userfaultfd`, `ptrace`, `process_vm_*`, and `pidfd_getfd` **allowed**.
         *
         * @apiNote Upstream compatibility preset only; prefer [MAZEWALL] or harden via [builder].
         */
        ELASTICSEARCH(isUpstreamCompatibilityOnly = true),

        /**
         * **SECURITY WARNING — upstream compatibility only.**
         * Matches OpenSearch's exact Seccomp syscall filter:
         * `{EXECVE, EXECVEAT, FORK, VFORK, PTRACE, PROCESS_VM_READV, PROCESS_VM_WRITEV, PIDFD_GETFD}`.
         * Leaves `io_uring`, `memfd_create`, `memfd_secret`, `unshare`, `setns`, `bpf`,
         * and `userfaultfd` **allowed**.
         *
         * @apiNote Upstream compatibility preset only; prefer [MAZEWALL] or harden via [builder].
         */
        OPENSEARCH(isUpstreamCompatibilityOnly = true),
    }

    /** Scope of Landlock ruleset enforcement during [ProcessLockdown] installation. */
    public enum class LandlockProcessScope {
        /**
         * Process-wide synchronization via `LANDLOCK_RESTRICT_SELF_TSYNC` (default, fail-closed).
         * Requires Linux Landlock ABI v8+.
         */
        PROCESS_WIDE_TSYNC,

        /**
         * Restricts only the calling thread (explicit opt-in for early single-threaded `main()`
         * on Landlock ABI v1–v7).
         */
        CALLING_THREAD_ONLY,
    }

    /** Verified result of applying a Landlock ruleset inside [ProcessLockdown]. */
    public class LandlockReceipt internal constructor(
        public val abiVersion: Int,
        public val processWide: Boolean,
        public val appliedRuleCount: Int,
        public val deniedTcpBind: Boolean,
        public val handledFilesystemAccessMask: Long,
        public val handledNetworkAccessMask: Long = 0L,
    ) {
        override fun equals(other: Any?): Boolean =
            other is LandlockReceipt &&
                abiVersion == other.abiVersion &&
                processWide == other.processWide &&
                appliedRuleCount == other.appliedRuleCount &&
                deniedTcpBind == other.deniedTcpBind &&
                handledFilesystemAccessMask == other.handledFilesystemAccessMask &&
                handledNetworkAccessMask == other.handledNetworkAccessMask

        override fun hashCode(): Int =
            Objects.hash(
                abiVersion,
                processWide,
                appliedRuleCount,
                deniedTcpBind,
                handledFilesystemAccessMask,
                handledNetworkAccessMask,
            )

        override fun toString(): String =
            "LandlockReceipt(abiVersion=$abiVersion, processWide=$processWide, " +
                "appliedRuleCount=$appliedRuleCount, deniedTcpBind=$deniedTcpBind, " +
                "handledFilesystemAccessMask=$handledFilesystemAccessMask, " +
                "handledNetworkAccessMask=$handledNetworkAccessMask)"

        internal companion object {
            @JvmSynthetic
            internal fun from(receipt: LandlockWriteAllowlist.WriteAllowlistReceipt): LandlockReceipt =
                LandlockReceipt(
                    abiVersion = receipt.abiVersion,
                    processWide = receipt.processWide,
                    appliedRuleCount = receipt.appliedRuleCount,
                    deniedTcpBind = receipt.deniedTcpBind,
                    handledFilesystemAccessMask = receipt.handledFilesystemAccessMask,
                    handledNetworkAccessMask = receipt.handledNetworkAccessMask,
                )
        }
    }

    /** Verified result of an atomic [ProcessLockdown] installation. */
    public class Receipt internal constructor(
        public val architecture: String,
        public val preset: Preset,
        public val filterDepth: Int,
        public val spawnerChannelOpen: Boolean = false,
        public val landlock: LandlockReceipt? = null,
    ) {
        override fun equals(other: Any?): Boolean =
            other is Receipt &&
                architecture == other.architecture &&
                preset == other.preset &&
                filterDepth == other.filterDepth &&
                spawnerChannelOpen == other.spawnerChannelOpen &&
                landlock == other.landlock

        override fun hashCode(): Int = Objects.hash(architecture, preset, filterDepth, spawnerChannelOpen, landlock)

        override fun toString(): String =
            "Receipt(architecture=$architecture, preset=$preset, filterDepth=$filterDepth, " +
                "spawnerChannelOpen=$spawnerChannelOpen, landlock=${landlock ?: "none"})"

        internal companion object {
            @JvmSynthetic
            internal fun from(
                preset: Preset,
                installed: ProcessFilterInstaller.InstalledProcessFilter,
                landlock: LandlockWriteAllowlist.WriteAllowlistReceipt?,
            ): Receipt =
                Receipt(
                    architecture = installed.arch.name.lowercase(Locale.ROOT),
                    preset = preset,
                    filterDepth = installed.filterDepth,
                    spawnerChannelOpen = installed.spawnerChannelOpen,
                    landlock = landlock?.let(LandlockReceipt::from),
                )
        }
    }

    /** Immutable internal snapshot of Landlock rules requested on a [Builder]. */
    internal data class LandlockSpec(
        val readOnlyFilesystem: Boolean = false,
        val writablePaths: Set<Path> = emptySet(),
        val denyExecute: Boolean = false,
        val allowedExecutePaths: Set<Path> = emptySet(),
        val denyTcpBind: Boolean = false,
        val allowedTcpBindPorts: Set<Int> = emptySet(),
        val allowedTcpConnectPorts: Set<Int> = emptySet(),
        val scope: LandlockProcessScope = LandlockProcessScope.PROCESS_WIDE_TSYNC,
    ) {
        val hasAnyRestriction: Boolean
            get() =
                readOnlyFilesystem ||
                    writablePaths.isNotEmpty() ||
                    denyExecute ||
                    allowedExecutePaths.isNotEmpty() ||
                    denyTcpBind ||
                    allowedTcpBindPorts.isNotEmpty() ||
                    allowedTcpConnectPorts.isNotEmpty()
    }

    /** Fluent builder for an atomic Landlock-then-Seccomp [ProcessLockdown] installation. */
    public class Builder internal constructor(
        private val preset: Preset,
    ) {
        private val extraBlockedSyscalls: MutableSet<Syscall> = LinkedHashSet()
        private var allowExecutableMappings: Boolean = true
        private var extraPolicy: PolicyDefinition<PolicyScope.ProcessWideSafe>? = null

        private var readOnlyFs: Boolean = false
        private val writablePaths: MutableSet<Path> = LinkedHashSet()
        private var denyExecute: Boolean = false
        private val allowedExecutePaths: MutableSet<Path> = LinkedHashSet()
        private var denyTcpBind: Boolean = false
        private val allowedTcpBindPorts: MutableSet<Int> = LinkedHashSet()
        private val allowedTcpConnectPorts: MutableSet<Int> = LinkedHashSet()
        private var landlockScope: LandlockProcessScope = LandlockProcessScope.PROCESS_WIDE_TSYNC

        @IgnorableReturnValue
        public fun blockIoUring(): Builder = apply { extraBlockedSyscalls.addAll(ProcessFilterInstaller.IO_URING_SYSCALLS) }

        @IgnorableReturnValue
        public fun blockMemfd(): Builder = apply { extraBlockedSyscalls.addAll(ProcessFilterInstaller.MEMFD_SYSCALLS) }

        @IgnorableReturnValue
        public fun blockNamespaces(): Builder = apply { extraBlockedSyscalls.addAll(ProcessFilterInstaller.NAMESPACE_SYSCALLS) }

        @IgnorableReturnValue
        public fun blockBpfAndUserfaultfd(): Builder = apply { extraBlockedSyscalls.addAll(ProcessFilterInstaller.BPF_AND_USERFAULTFD_SYSCALLS) }

        @IgnorableReturnValue
        public fun blockPtraceAndProcessVm(): Builder = apply { extraBlockedSyscalls.addAll(ProcessFilterInstaller.PTRACE_AND_PROCESS_VM_SYSCALLS) }

        @IgnorableReturnValue
        public fun blockNetwork(): Builder =
            apply {
                extraBlockedSyscalls.addAll(SyscallGroups.NETWORK_ALL)
                extraBlockedSyscalls.addAll(ProcessFilterInstaller.IO_URING_SYSCALLS)
            }

        @IgnorableReturnValue
        public fun blockSyscalls(vararg syscalls: Syscall): Builder = apply { extraBlockedSyscalls.addAll(syscalls) }

        @IgnorableReturnValue
        public fun blockSyscalls(syscalls: Iterable<Syscall>): Builder = apply { extraBlockedSyscalls.addAll(syscalls) }

        /** Composes an additional process-wide Seccomp policy on top of the selected preset. */
        @IgnorableReturnValue
        public fun withPolicy(policy: Policy<PolicyScope.ProcessWideSafe, *>): Builder =
            apply {
                val def = policy.definition
                def.requireNoWorkerFilesystemIntent()
                extraPolicy =
                    if (extraPolicy == null) {
                        def
                    } else {
                        PolicyDefinition.combineAllClaimingScope(listOf(checkNotNull(extraPolicy), def))
                    }
            }

        /**
         * Explicitly denies `mmap`/`mprotect` with `PROT_EXEC`. Fails closed on HotSpot JVMs
         * via [io.mazewall.seccomp.WxRuntimeGuard]; intended for GraalVM Native Image / strict W^X.
         */
        @IgnorableReturnValue
        public fun denyExecutableMappings(): Builder = apply { allowExecutableMappings = false }

        /** Denies filesystem write/mutation rights across the entire filesystem unless granted by [allowWritesOnlyUnder]. */
        @IgnorableReturnValue
        public fun readOnlyFilesystem(): Builder = apply { readOnlyFs = true }

        /** Restricts filesystem write/mutation rights exclusively to [paths]. */
        @IgnorableReturnValue
        public fun allowWritesOnlyUnder(vararg paths: Path): Builder = apply { writablePaths.addAll(paths) }

        /** Restricts filesystem write/mutation rights exclusively to [paths]. */
        @IgnorableReturnValue
        public fun allowWritesOnlyUnder(paths: Collection<Path>): Builder = apply { writablePaths.addAll(paths) }

        /** Denies `LANDLOCK_ACCESS_FS_EXECUTE` everywhere unless granted by [allowExecuteOnly]. */
        @IgnorableReturnValue
        public fun denyExecute(): Builder = apply { denyExecute = true }

        /** Restricts `LANDLOCK_ACCESS_FS_EXECUTE` exclusively to [paths]. */
        @IgnorableReturnValue
        public fun allowExecuteOnly(vararg paths: Path): Builder = apply { allowedExecutePaths.addAll(paths) }

        /** Restricts `LANDLOCK_ACCESS_FS_EXECUTE` exclusively to [paths]. */
        @IgnorableReturnValue
        public fun allowExecuteOnly(paths: Collection<Path>): Builder = apply { allowedExecutePaths.addAll(paths) }

        /** Denies all TCP `bind()` calls via Landlock ABI v4+. */
        @IgnorableReturnValue
        public fun denyTcpBind(): Builder = apply { denyTcpBind = true }

        /** Restricts TCP `bind()` calls exclusively to [ports] via Landlock ABI v4+. */
        @IgnorableReturnValue
        public fun allowTcpBindPorts(vararg ports: Int): Builder =
            apply {
                ports.forEach { port ->
                    require(port in 1..MAX_TCP_PORT) { "TCP port out of range: $port" }
                    allowedTcpBindPorts.add(port)
                }
            }

        /** Restricts TCP `connect()` calls exclusively to [ports] via Landlock ABI v4+. */
        @IgnorableReturnValue
        public fun allowTcpConnectPorts(vararg ports: Int): Builder =
            apply {
                ports.forEach { port ->
                    require(port in 1..MAX_TCP_PORT) { "TCP port out of range: $port" }
                    allowedTcpConnectPorts.add(port)
                }
            }

        /** Sets the Landlock enforcement scope. Defaults to [LandlockProcessScope.PROCESS_WIDE_TSYNC]. */
        @IgnorableReturnValue
        public fun landlockScope(scope: LandlockProcessScope): Builder = apply { landlockScope = scope }

        internal fun buildSeccompPolicy(): PolicyDefinition<PolicyScope.ProcessWideSafe> {
            val blocked = presetBlockedSyscalls(preset) + extraBlockedSyscalls
            val basePolicy = ProcessFilterInstaller.policyDefinition(blocked, allowExecutableMappings)
            val composed =
                extraPolicy?.let { extra ->
                    PolicyDefinition.combineAllClaimingScope(listOf(basePolicy, extra))
                } ?: basePolicy
            return if (!allowExecutableMappings && composed.allowMmapExec) {
                composed.copy(allowMmapExec = false).frozenCopy()
            } else {
                composed
            }
        }

        internal fun buildLandlockSpec(): LandlockSpec =
            LandlockSpec(
                readOnlyFilesystem = readOnlyFs,
                writablePaths = writablePaths.toSet(),
                denyExecute = denyExecute,
                allowedExecutePaths = allowedExecutePaths.toSet(),
                denyTcpBind = denyTcpBind,
                allowedTcpBindPorts = allowedTcpBindPorts.toSet(),
                allowedTcpConnectPorts = allowedTcpConnectPorts.toSet(),
                scope = landlockScope,
            )

        /**
         * Atomically installs Landlock (when configured) followed by Seccomp under
         * [ContainmentStateRegistry.withProcessWriteLock].
         */
        public fun install(): Receipt {
            val seccompPolicy = buildSeccompPolicy()
            val landlockSpec = buildLandlockSpec()
            return ContainmentStateRegistry.withProcessWriteLock {
                val landlockReceipt =
                    if (landlockSpec.hasAnyRestriction) {
                        LandlockWriteAllowlist.install(landlockSpec, underProcessWriteLock = true)
                    } else {
                        null
                    }
                val seccompReceipt = ProcessFilterInstaller.installLocked(seccompPolicy)
                Receipt.from(preset, seccompReceipt, landlockReceipt)
            }
        }
    }

    /** Creates a fluent builder for [preset]. */
    @JvmStatic
    public fun builder(preset: Preset): Builder = Builder(preset)

    /** Applies [preset] to all existing and future threads with default HotSpot-safe settings. */
    @JvmStatic
    public fun install(preset: Preset): Receipt = builder(preset).install()

    /** Kotlin DSL overload for configuring and atomically installing [preset]. */
    public fun install(
        preset: Preset,
        configure: Builder.() -> Unit,
    ): Receipt = builder(preset).apply(configure).install()

    private const val MAX_TCP_PORT = 65_535

    internal fun presetBlockedSyscalls(preset: Preset): Set<Syscall> =
        when (preset) {
            Preset.MAZEWALL -> ProcessFilterInstaller.MAZEWALL_BLOCKED_SYSCALLS
            Preset.ELASTICSEARCH -> ProcessFilterInstaller.ELASTICSEARCH_BLOCKED_SYSCALLS
            Preset.OPENSEARCH -> ProcessFilterInstaller.OPENSEARCH_BLOCKED_SYSCALLS
        }
}
