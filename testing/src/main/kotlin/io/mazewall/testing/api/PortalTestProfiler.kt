@file:OptIn(
    io.mazewall.enforcer.api.MazewallExperimental::class,
    io.mazewall.platform.lifecycle.MazewallInternal::class,
)

package io.mazewall.testing.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.portal.Capability
import io.mazewall.portal.testing.PortalLoopbackHarness
import io.mazewall.testing.internal.testing.GrantedDescriptorSupport
import io.mazewall.testing.internal.testing.InternalSnapshotGuard
import org.jetbrains.annotations.ApiStatus
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.function.Consumer

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Experimental bridge adapting `:portals:testing` [PortalLoopbackHarness] and [Capability.ReadFd]
 * grants into kernel-enforced [IoBoundarySpec] assertions via [TestProfiler].
 *
 * Requires `:portals:runtime` and `:portals:testing` on the test classpath (`compileOnly` /
 * `requires static` in `io.mazewall.testing`).
 */
@MazewallExperimental
@ApiStatus.Experimental
public object PortalTestProfiler {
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
     *   intermediate ancestors and descendants are not checked) and adds both its normalized
     *   absolute path and real path to [IoBoundarySpec.allowedReadWritePathPrefixes]. Because
     *   path-based syscalls match raw path operands prior to kernel symlink resolution,
     *   pre-existing symlinks inside [allowScratchDir] combined with `O_TRUNC` or metadata
     *   mutations (`truncate`, `chmod`, `chown`, `openat(..., O_WRONLY|O_TRUNC)`) can traverse
     *   outside the scratch prefix.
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
     * [TestProfiler.assertIoBoundaryValue]. Returns `null` only if skipped via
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
        return TestProfiler.assertIoBoundaryValue(spec, block)
    }
}
