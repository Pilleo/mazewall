package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.engine.JvmFloorPresets
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import java.io.File
import java.nio.file.Path
import java.util.regex.Pattern

/** Mutable, fixed worker-scope construction. Every mutator retains this builder; build freezes its definition. */
public class WorkerPolicyBuilder private constructor(
    internal var configuration: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
) {
    @IgnorableReturnValue
    public fun defaultAction(action: SeccompAction): WorkerPolicyBuilder = apply { configuration.defaultAction(action) }

    @IgnorableReturnValue
    public fun addAction(
        action: SeccompAction,
        vararg syscalls: Syscall,
    ): WorkerPolicyBuilder = apply { configuration.addAction(action, *syscalls) }

    @IgnorableReturnValue
    public fun allow(vararg syscalls: Syscall): WorkerPolicyBuilder = apply { configuration.allow(*syscalls) }

    @IgnorableReturnValue
    public fun block(vararg syscalls: Syscall): WorkerPolicyBuilder = apply { configuration.block(*syscalls) }

    @IgnorableReturnValue
    public fun unblock(vararg syscalls: Syscall): WorkerPolicyBuilder = apply { configuration.unblock(*syscalls) }

    /** Template composition can broaden grants. Use intersection to restrict an existing policy. */
    @IgnorableReturnValue
    public fun base(policy: Policy<*, *>): WorkerPolicyBuilder = base(policy.definition)

    @IgnorableReturnValue
    public fun base(definition: PolicyDefinition<*>): WorkerPolicyBuilder = apply { val _ = configuration.baseAny(definition) }

    /** Assigns complete filesystem intent before installation, replacing previously configured grants. */
    @IgnorableReturnValue
    public fun filesystem(policy: FileSystemPolicy): WorkerPolicyBuilder = apply { val _ = configuration.setFilesystem(policy) }

    @IgnorableReturnValue
    public fun allowFsRead(vararg paths: String): WorkerPolicyBuilder =
        apply {
        paths.forEach { configuration = configuration.allowFsRead(it) }
    }

    @IgnorableReturnValue
    public fun allowFsRead(path: SandboxedPath): WorkerPolicyBuilder = apply { configuration = configuration.allowFsRead(path) }

    @IgnorableReturnValue
    public fun allowFsRead(vararg paths: Path): WorkerPolicyBuilder = apply { paths.forEach { allowFsRead(it.toString()) } }

    @IgnorableReturnValue
    public fun allowFsRead(vararg files: File): WorkerPolicyBuilder = apply { files.forEach { allowFsRead(it.path) } }

    @IgnorableReturnValue
    public fun allowFsWrite(vararg paths: String): WorkerPolicyBuilder =
        apply {
        paths.forEach { configuration = configuration.allowFsWrite(it) }
    }

    @IgnorableReturnValue
    public fun allowFsWrite(path: SandboxedPath): WorkerPolicyBuilder = apply { configuration = configuration.allowFsWrite(path) }

    @IgnorableReturnValue
    public fun allowFsWrite(vararg paths: Path): WorkerPolicyBuilder = apply { paths.forEach { allowFsWrite(it.toString()) } }

    @IgnorableReturnValue
    public fun allowFsWrite(vararg files: File): WorkerPolicyBuilder = apply { files.forEach { allowFsWrite(it.path) } }

    @IgnorableReturnValue
    public fun allowFsReadWrite(vararg paths: String): WorkerPolicyBuilder =
        apply {
        allowFsRead(*paths)
        allowFsWrite(*paths)
    }

    @IgnorableReturnValue
    public fun allowFsReadWrite(vararg paths: Path): WorkerPolicyBuilder = apply { paths.forEach { allowFsReadWrite(it.toString()) } }

    @IgnorableReturnValue
    public fun allowFsReadWrite(vararg files: File): WorkerPolicyBuilder = apply { files.forEach { allowFsReadWrite(it.path) } }

    @IgnorableReturnValue
    public fun allowFsExecute(vararg paths: String): WorkerPolicyBuilder =
        apply {
            paths.forEach { configuration = configuration.allowFsExecute(it) }
        }

    @IgnorableReturnValue
    public fun allowFsExecute(path: SandboxedPath): WorkerPolicyBuilder =
        apply {
            configuration = configuration.allowFsExecute(path)
        }

    @IgnorableReturnValue
    public fun allowFsExecute(vararg paths: Path): WorkerPolicyBuilder = apply { paths.forEach { allowFsExecute(it.toString()) } }

    @IgnorableReturnValue
    public fun allowFsExecute(vararg files: File): WorkerPolicyBuilder = apply { files.forEach { allowFsExecute(it.path) } }

    @IgnorableReturnValue
    public fun tcpConnectPolicy(policy: TcpPortPolicy): WorkerPolicyBuilder =
        apply {
            configuration = configuration.tcpConnectPolicy(policy)
        }

    @IgnorableReturnValue
    public fun allowTcpConnectPorts(vararg ports: Int): WorkerPolicyBuilder =
        apply {
            configuration = configuration.allowTcpConnectPortSet(ports.toSet())
        }

    @IgnorableReturnValue
    public fun tcpBindPolicy(policy: TcpPortPolicy): WorkerPolicyBuilder =
        apply {
            configuration = configuration.tcpBindPolicy(policy)
        }

    @IgnorableReturnValue
    public fun allowTcpBindPorts(vararg ports: Int): WorkerPolicyBuilder =
        apply {
            configuration = configuration.allowTcpBindPortSet(ports.toSet())
        }

    @IgnorableReturnValue
    public fun allowJvmClasspath(): WorkerPolicyBuilder = apply { configuration = configuration.allowJvmClasspath() }

    @IgnorableReturnValue
    public fun blockProcessCreation(): WorkerPolicyBuilder = apply { configuration.blockProcessCreation() }

    @IgnorableReturnValue
    public fun blockCrossProcessInspection(): WorkerPolicyBuilder = apply { configuration.blockCrossProcessInspection() }

    @IgnorableReturnValue
    public fun blockNetwork(): WorkerPolicyBuilder = apply { configuration.blockNetwork() }

    @IgnorableReturnValue
    public fun blockFilesystemMutations(): WorkerPolicyBuilder = apply { configuration.blockFilesystemMutations() }

    @IgnorableReturnValue
    public fun denyExecutableMappings(): WorkerPolicyBuilder = apply { configuration.denyExecutableMappings() }

    @JvmOverloads
    @IgnorableReturnValue
    public fun allowMmapExec(allow: Boolean = true): WorkerPolicyBuilder = apply { configuration.setExecutableMappings(allow) }

    @JvmOverloads
    @IgnorableReturnValue
    public fun allowNonThreadClone(allow: Boolean = true): WorkerPolicyBuilder = apply { configuration.setNonThreadClone(allow) }

    /** Unsafe pointer-bearing prctl options retain the documented sibling-thread TOCTOU limitation. */
    @JvmOverloads
    @IgnorableReturnValue
    public fun allowUnsafePrctl(allow: Boolean = true): WorkerPolicyBuilder = apply { configuration.setUnsafePrctl(allow) }

    @IgnorableReturnValue
    public fun lockIntelCet(): WorkerPolicyBuilder = apply { configuration.lockIntelCet() }

    @IgnorableReturnValue
    public fun customViolationPhrase(phrase: String): WorkerPolicyBuilder = apply { configuration.customViolationPhrase(phrase) }

    @IgnorableReturnValue
    public fun customViolationRegex(regex: Regex): WorkerPolicyBuilder = apply { configuration.customViolationRegex(regex) }

    @IgnorableReturnValue
    public fun customViolationRegex(regex: String): WorkerPolicyBuilder = customViolationRegex(Regex(regex))

    @IgnorableReturnValue
    public fun customViolationRegex(pattern: Pattern): WorkerPolicyBuilder = customViolationRegex(pattern.toRegex())

    public fun build(): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> = Policy(configuration.build())

    public companion object {
        @JvmStatic
        public fun denyList(): WorkerPolicyBuilder = WorkerPolicyBuilder(PolicyBuilder<PolicyScope.ThreadLocalOnly>())

        @JvmStatic
        public fun allowList(): WorkerPolicyBuilder =
            WorkerPolicyBuilder(
                PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                    .defaultAction(SeccompAction.ACT_ERRNO())
                    .apply { JvmFloorPresets.fullJvmFloor().forEach { allow(it) } },
            )

        @JvmStatic
        public fun from(base: Policy<*, *>): WorkerPolicyBuilder = from(base.definition)

        @JvmStatic
        public fun from(base: PolicyDefinition<*>): WorkerPolicyBuilder =
            WorkerPolicyBuilder(
                PolicyBuilder<PolicyScope.ThreadLocalOnly>().apply {
                    copyBaseFrom(base, adoptDefaultAction = true)
                },
            )
    }
}

/** Restricts `socket(domain, ...)` creation to the provided Linux address families (empty blocks all). */
@IgnorableReturnValue
public fun WorkerPolicyBuilder.restrictSocketDomains(domains: Set<Int>): WorkerPolicyBuilder = apply { configuration.restrictSocketDomains(domains) }

/** Restricts `socket(domain, ...)` creation according to [policy]. */
@IgnorableReturnValue
public fun WorkerPolicyBuilder.restrictSocketDomains(policy: SocketDomainPolicy): WorkerPolicyBuilder = apply { configuration.restrictSocketDomains(policy) }
