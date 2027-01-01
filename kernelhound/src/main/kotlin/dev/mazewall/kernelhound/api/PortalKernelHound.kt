@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.kernelhound.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.internal.testing.GrantedDescriptorSupport
import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import dev.mazewall.kernelhound.internal.testing.PortalTwoDomainSupport
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.function.ThrowingRunnable
import dev.mazewall.portal.Capability
import dev.mazewall.portal.testing.PortalLoopbackHarness
import org.jetbrains.annotations.ApiStatus
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.function.Consumer

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Experimental bridge adapting `:portals:testing` [PortalLoopbackHarness] and [Capability.ReadFd]
 * grants into kernel-enforced [IoBoundarySpec] assertions via [KernelHound].
 *
 * Requires `:portals:runtime` and `:portals:testing` on the test classpath (`compileOnly` /
 * `requires static` in `dev.mazewall.kernelhound`).
 */
@MazewallExperimental
@ApiStatus.Experimental
public object PortalKernelHound {
    /**
     * Extracts the immutable Linux `(st_dev, st_ino)` identity from a live regular-file
     * [Capability.ReadFd] under an internal snapshot guard. Fails closed if [grant] is closed or
     * does not reference a regular file.
     */
    @JvmStatic
    public fun descriptorIdentity(grant: Capability.ReadFd): GrantedDescriptorIdentity =
        InternalSnapshotGuard.guarded {
            val native = LinuxNative.snapshot()
            grant.borrow { fd ->
                GrantedDescriptorSupport.fstatRegularDescriptorIdentity(native, fd, "Capability.ReadFd")
            }
        }

    /**
     * Builds a fail-closed [IoBoundarySpec] suited to in-process [PortalLoopbackHarness] guest
     * worker pre-flight checks:
     *
     * - forbids external network, DNS, UDP/datagram sockets, `AF_UNIX`, `bind`/`listen`/`accept`,
     *   `execve`/`execveat`, native `.so` loads outside `${java.home}`, `io_uring`, FD leaks,
     *   ambient disk I/O, and ambient disk writes (`forbidDiskWritesOnly(true)`, guarding
     *   `/etc/hosts`/`/etc/resolv.conf` writes even if `forbidDnsLookups(false)` is overridden);
     * - keeps `allowFileBackedMmap(false)` so ambient file-backed `mmap(2)` stays forbidden while
     *   read-only `PROT_READ` mappings and `/proc/self/fd/<N>` `O_RDONLY` reopens of
     *   [grantedCapabilities] remain permitted;
     * - when [allowScratchDir] is non-null, validates that the leaf directory exists, is a
     *   directory, and is not a symlink (via `NOFOLLOW_LINKS` under an internal snapshot guard;
     *   intermediate ancestors and descendants are not checked eagerly at registration time) and adds both its normalized
     *   absolute path and real path to [IoBoundarySpec.allowedReadWritePathPrefixes]. At syscall
     *   evaluation time, write-intent path syscalls run `AllowedWritePathGuard` under an internal
     *   snapshot guard to reject pre-existing parent and (where dereferenced) leaf/chained/dangling
     *   symlink escapes outside [allowScratchDir] (including 0-byte `O_CREAT`, `O_TRUNC`,
     *   `truncate`, `chmod`, and `chown`). Concurrent symlink swaps occurring after
     *   `seccomp_unotify` inspection remain an inherent kernel TOCTOU boundary.
     *
     * [configure] runs after all derived defaults so callers may customize `scopeName`,
     * `onUnsupportedPlatform`, or individual rules.
     */
    @JvmStatic
    @JvmOverloads
    public fun workerBoundarySpec(
        grantedCapabilities: Collection<Capability.ReadFd> = emptyList(),
        allowScratchDir: Path? = null,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
    ): IoBoundarySpec {
        val grantedIdentities = grantedCapabilities.map(::descriptorIdentity)
        var builder =
            IoBoundarySpec
                .builder()
                .scopeName("portal-worker")
                .forbidExternalNetwork(true)
                .forbidDnsLookups(true)
                .forbidDatagramSockets(true)
                .forbidUnixDomainSockets(true)
                .forbidBindListen(true)
                .forbidAccept(true)
                .forbidProcessExec(true)
                .forbidNativeLibraryLoads(true)
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .forbidDiskWritesOnly(true)
                .forbidFdLeaks(true)
                .allowIoUring(false)
                .allowFileBackedMmap(false)
                .allowGrantedDescriptorIdentities(grantedIdentities)
        if (allowScratchDir != null) {
            builder = builder.allowReadWritePathPrefixes(GrantedDescriptorSupport.validateScratchDirectoryPrefixes(allowScratchDir))
        }
        configure.accept(builder)
        return builder.build()
    }

    /**
     * Executes [block] against [harness] under [workerBoundarySpec] enforced by
     * [KernelHound.assertIoBoundaryValue]. Returns `null` only if skipped via
     * [OnUnsupportedPlatform].
     *
     * [harness] is retained to type-anchor the contract under test and is not inspected for
     * closed state; a closed harness fails when [block] invokes `harness.service`.
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    @Suppress("UnusedParameter") // SUPPRESSION-RATIONALE: [api-anchor] Anchors call sites to an active PortalLoopbackHarness lifecycle per contract signature.
    public fun <T> assertWorkerIoBoundary(
        harness: PortalLoopbackHarness<*>,
        grantedCapabilities: Collection<Capability.ReadFd> = emptyList(),
        allowScratchDir: Path? = null,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
        block: Callable<T>,
    ): T? {
        val spec =
            workerBoundarySpec(
                grantedCapabilities = grantedCapabilities,
                allowScratchDir = allowScratchDir,
                configure = configure,
            )
        return KernelHound.assertIoBoundaryValue(spec, block)
    }

    /**
     * Wraps a `@PortalCallback` implementation in a dynamic proxy that tracks per-`logicalThreadId`
     * callback depth across normal returns, `RuntimeException`s, checked exceptions, and `Error`s.
     *
     * Use when `captureStackTraces` is disabled on both domains or to annotate explicit host
     * callback boundaries. `equals`, `hashCode`, and `toString` are forwarded directly to [impl]
     * without entering callback depth. Rejects non-interface [callbackInterface] classes.
     */
    @JvmStatic
    public fun <C : Any> wrapCallback(
        callbackInterface: Class<C>,
        impl: C,
    ): C = PortalTwoDomainSupport.wrapCallback(callbackInterface, impl)

    /**
     * Executes [block] against [harness] with separate [IoBoundarySpec] enforcement for guest
     * worker code ([workerBoundarySpec] customized by [workerConfigure]) and host `@PortalCallback`
     * invocations ([hostCallbackSpec]).
     *
     * When [forbidUnclosedPortalHandles] is `true`, asserts on normal completion of [block] that
     * `harness.activeHandleCount` did not increase, failing with [ViolationRule.UNCLOSED_PORTAL_HANDLE]
     * without masking exceptions thrown by [block]. Returns `null` only if skipped via
     * [OnUnsupportedPlatform] (evaluating the strictest policy across both domains).
     *
     * Because two-domain execution shares a single Layer 1 `ScopeHandle`, setting
     * `maxDbBytesTransferred` on both domains requires non-empty disjoint `dbPorts` on both specs
     * (overlapping or empty `dbPorts` are rejected via `IllegalArgumentException`). When both specs
     * enable `forbidOrphanedSubprocesses`, the worker domain owns unaffiliated descendant processes
     * unless the syscall originates inside a callback frame.
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun <T> assertTwoDomainIoBoundary(
        harness: PortalLoopbackHarness<*>,
        hostCallbackSpec: IoBoundarySpec,
        grantedCapabilities: Collection<Capability.ReadFd> = emptyList(),
        allowScratchDir: Path? = null,
        forbidUnclosedPortalHandles: Boolean = true,
        workerConfigure: Consumer<IoBoundarySpec.Builder> = Consumer {},
        block: Callable<T>,
    ): T? {
        val workerSpec =
            workerBoundarySpec(
                grantedCapabilities = grantedCapabilities,
                allowScratchDir = allowScratchDir,
                configure = workerConfigure,
            )
        return PortalTwoDomainSupport.execute(
            workerSpec = workerSpec,
            hostCallbackSpec = hostCallbackSpec,
            activeHandleCount = { harness.activeHandleCount },
            forbidUnclosedPortalHandles = forbidUnclosedPortalHandles,
            block = { block.call() },
        )
    }

    /**
     * Void counterpart to [assertTwoDomainIoBoundary] for blocks that do not return a value.
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun assertTwoDomainIoBoundaryVoid(
        harness: PortalLoopbackHarness<*>,
        hostCallbackSpec: IoBoundarySpec,
        grantedCapabilities: Collection<Capability.ReadFd> = emptyList(),
        allowScratchDir: Path? = null,
        forbidUnclosedPortalHandles: Boolean = true,
        workerConfigure: Consumer<IoBoundarySpec.Builder> = Consumer {},
        block: ThrowingRunnable,
    ) {
        val _ =
            assertTwoDomainIoBoundary(
                harness = harness,
                hostCallbackSpec = hostCallbackSpec,
                grantedCapabilities = grantedCapabilities,
                allowScratchDir = allowScratchDir,
                forbidUnclosedPortalHandles = forbidUnclosedPortalHandles,
                workerConfigure = workerConfigure,
                block = {
                    block.run()
                    Unit
                },
            )
    }
}
