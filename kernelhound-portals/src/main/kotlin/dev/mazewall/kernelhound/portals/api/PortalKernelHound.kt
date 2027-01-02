@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)
@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [reflection-boundary] PortalKernelHound.wrapCallback requires java.lang.reflect.Proxy/Method/InvocationTargetException.

package dev.mazewall.kernelhound.portals.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.RegularFileIdentity
import dev.mazewall.kernelhound.spi.KernelHoundBridgeSpi
import dev.mazewall.platform.function.ThrowingRunnable
import dev.mazewall.portal.Capability
import dev.mazewall.portal.testing.PortalLoopbackHarness
import org.jetbrains.annotations.ApiStatus
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.nio.file.Path
import java.util.concurrent.Callable
import java.util.function.Consumer

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Experimental bridge adapting `:portals:testing` [PortalLoopbackHarness] and [Capability.ReadFd]
 * grants into kernel-enforced [IoBoundarySpec] assertions via [KernelHound].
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
    public fun descriptorIdentity(grant: Capability.ReadFd): RegularFileIdentity =
        KernelHoundBridgeSpi.guarded {
            grant.borrow { fd ->
                KernelHoundBridgeSpi.fstatRegularDescriptorIdentity(fd, "Capability.ReadFd")
            }
        }

    /**
     * Builds a fail-closed [IoBoundarySpec] suited to in-process [PortalLoopbackHarness] guest
     * worker pre-flight checks using closed Policy ADTs.
     */
    @JvmStatic
    @JvmOverloads
    public fun workerBoundarySpec(
        grantedCapabilities: Collection<Capability.ReadFd> = emptyList(),
        allowScratchDir: Path? = null,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
    ): IoBoundarySpec {
        val grantedIdentities = grantedCapabilities.map(::descriptorIdentity).toSet()
        val scratchPrefixes =
            if (allowScratchDir != null) {
                KernelHoundBridgeSpi.validateScratchDirectoryPrefixes(allowScratchDir)
            } else {
                emptySet()
            }
        val builder =
            IoBoundarySpec
                .builder()
                .scopeName("portal-worker")
                .networkPolicy(NetworkPolicy.denyAll())
                .descendantPolicy(DescendantPolicy.ForbidExec)
                .diskPolicy(
                    DiskPolicy.Forbidden(
                        allowedReadWritePathPrefixes = scratchPrefixes,
                        allowedGrantedDescriptors = grantedIdentities,
                        ignoreClasspathJars = true,
                        allowFileBackedMmap = false,
                    ),
                ).forbidNativeLibraryLoads(true)
                .forbidFdLeaks(true)
                .allowIoUring(false)
        configure.accept(builder)
        return builder.build()
    }

    /**
     * Value-returning counterpart to [assertWorkerIoBoundary].
     * Returns `null` only if skipped via [dev.mazewall.kernelhound.api.OnUnsupportedPlatform].
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    @Suppress("UnusedParameter") // SUPPRESSION-RATIONALE: [api-anchor] Anchors call sites to an active PortalLoopbackHarness lifecycle per contract signature.
    public fun <T> assertWorkerIoBoundaryValue(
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
     * Executes [block] against [harness] under [workerBoundarySpec] enforced by [KernelHound].
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    @Suppress("UnusedParameter") // SUPPRESSION-RATIONALE: [api-anchor] Anchors call sites to an active PortalLoopbackHarness lifecycle per contract signature.
    public fun assertWorkerIoBoundary(
        harness: PortalLoopbackHarness<*>,
        grantedCapabilities: Collection<Capability.ReadFd> = emptyList(),
        allowScratchDir: Path? = null,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
        block: ThrowingRunnable,
    ) {
        val _ =
            assertWorkerIoBoundaryValue(
                harness = harness,
                grantedCapabilities = grantedCapabilities,
                allowScratchDir = allowScratchDir,
                configure = configure,
                block = {
                    block.run()
                    Unit
                },
            )
    }

    /**
     * Wraps a `@PortalCallback` implementation in a dynamic proxy that tracks per-`logicalThreadId`
     * callback depth across normal returns, exceptions, and `Error`s.
     */
    @JvmStatic
    public fun <C : Any> wrapCallback(
        callbackInterface: Class<C>,
        impl: C,
    ): C {
        require(callbackInterface.isInterface) {
            "callbackInterface must be an interface: ${callbackInterface.name}"
        }
        val proxy =
            Proxy.newProxyInstance(
                callbackInterface.classLoader,
                arrayOf(callbackInterface),
            ) { _, method, args -> invokeCallbackProxy(impl, method, args) }
        return callbackInterface.cast(proxy)
    }

    /**
     * Value-returning counterpart to [assertTwoDomainIoBoundary].
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun <T> assertTwoDomainIoBoundaryValue(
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
        return KernelHoundBridgeSpi.executeTwoDomain(
            workerSpec = workerSpec,
            hostCallbackSpec = hostCallbackSpec,
            activeHandleCount = { harness.activeHandleCount },
            forbidUnclosedPortalHandles = forbidUnclosedPortalHandles,
            block = { block.call() },
        )
    }

    /**
     * Void counterpart to [assertTwoDomainIoBoundaryValue].
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun assertTwoDomainIoBoundary(
        harness: PortalLoopbackHarness<*>,
        hostCallbackSpec: IoBoundarySpec,
        grantedCapabilities: Collection<Capability.ReadFd> = emptyList(),
        allowScratchDir: Path? = null,
        forbidUnclosedPortalHandles: Boolean = true,
        workerConfigure: Consumer<IoBoundarySpec.Builder> = Consumer {},
        block: ThrowingRunnable,
    ) {
        val _ =
            assertTwoDomainIoBoundaryValue(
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

    private fun invokeCallbackProxy(
        impl: Any,
        method: Method,
        args: Array<out Any?>?,
    ): Any? {
        if (method.declaringClass == Any::class.java) {
            return when (method.name) {
                "equals" -> args?.firstOrNull() === impl || impl == args?.firstOrNull()
                "hashCode" -> impl.hashCode()
                "toString" -> impl.toString()
                else -> invokeTarget(impl, method, args)
            }
        }
        val logicalId = Thread.currentThread().threadId()
        KernelHoundBridgeSpi.enterPortalCallback(logicalId)
        return try {
            invokeTarget(impl, method, args)
        } finally {
            KernelHoundBridgeSpi.exitPortalCallback(logicalId)
        }
    }

    private fun invokeTarget(
        impl: Any,
        method: Method,
        args: Array<out Any?>?,
    ): Any? =
        try {
            if (args == null) {
                method.invoke(impl)
            } else {
                @Suppress("SpreadOperator") // SUPPRESSION-RATIONALE: [reflection-boundary] Dynamic proxy forwarding requires spreading the invocation arg array.
                method.invoke(impl, *args)
            }
        } catch (ex: InvocationTargetException) {
            throw ex.targetException
        }
}
