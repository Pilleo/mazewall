package dev.mazewall.portal.wire

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalTenantContext
import dev.mazewall.portal.PortalTypeAdapter
import java.util.Objects
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import kotlin.coroutines.Continuation
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.intrinsics.COROUTINE_SUSPENDED

/**
 * Stdlib-only coroutine bridge for Kotlin `suspend fun` portal contracts (zero `kotlinx-coroutines` dependency).
 *
 * Host calls run on virtual threads behind a [CompletableFuture] and return [COROUTINE_SUSPENDED]
 * immediately so callers never block or pin carrier threads.
 */
@MazewallInternal
public object PortalSuspendBridge {
    private val virtualExecutor: Executor =
        Executors.newThreadPerTaskExecutor(
            Thread.ofVirtual().name("mazewall-portal-suspend-", 0).factory(),
        )

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [coroutine-bridge] Every Throwable must complete the future so callers resume instead of hanging.
    @JvmStatic
    public fun submit(
        continuation: Continuation<Any?>,
        declaredExceptions: Array<Class<out Throwable>>?,
        call: () -> Any?,
    ): Any {
        val future = CompletableFuture<Any?>()
        // Register completion before submitting so resumeWith cannot race ahead of registration.
        future.whenComplete { value, error ->
            if (error != null) {
                continuation.resumeWith(Result.failure(error))
            } else {
                continuation.resumeWith(Result.success(value))
            }
        }
        val capturedCallback = PortalCallbackScope.capture()
        val capturedDeadline = PortalCallbackScope.currentDeadlineOrNull()
        val capturedTenant = PortalTenantContext.currentTenant()
        try {
            virtualExecutor.execute {
                PortalCallbackScope.withCaptured(capturedCallback) {
                    PortalCallbackScope.withCapturedDeadline(capturedDeadline) {
                        PortalTenantContext.withCaptured(capturedTenant) {
                            executeCall(future, declaredExceptions, call)
                        }
                    }
                }
            }
        } catch (failure: Error) {
            future.completeExceptionally(failure)
            throw failure
        } catch (failure: Exception) {
            future.completeExceptionally(failure)
        }
        return COROUTINE_SUSPENDED
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [coroutine-bridge] Forward every failure into the awaiting CompletableFuture so the caller receives the exact Throwable.
    private fun executeCall(
        future: CompletableFuture<Any?>,
        declaredExceptions: Array<Class<out Throwable>>?,
        call: () -> Any?,
    ) {
        try {
            future.complete(call())
        } catch (remote: PortalRemoteCallException) {
            completeRemoteFailure(future, remote, declaredExceptions)
        } catch (failure: Error) {
            future.completeExceptionally(failure)
            throw failure
        } catch (failure: Exception) {
            future.completeExceptionally(failure)
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [coroutine-bridge] Reconstructed declared exceptions and constructor errors must resume the continuation cleanly.
    private fun completeRemoteFailure(
        future: CompletableFuture<Any?>,
        remote: PortalRemoteCallException,
        declaredExceptions: Array<Class<out Throwable>>?,
    ) {
        if (declaredExceptions.isNullOrEmpty()) {
            future.completeExceptionally(remote)
            return
        }
        try {
            PortalDeclaredExceptionMapper.rethrow(remote, remote.declaredIndex, declaredExceptions)
        } catch (mapped: Error) {
            future.completeExceptionally(mapped)
            throw mapped
        } catch (mapped: Exception) {
            future.completeExceptionally(mapped)
        }
    }

    @JvmStatic
    public fun invokeWorkerSuspend(block: (Continuation<Any?>) -> Any?): Any? {
        val future = CompletableFuture<Any?>()
        val continuation =
            object : Continuation<Any?> {
                override val context: CoroutineContext = EmptyCoroutineContext

                override fun resumeWith(result: Result<Any?>) {
                    val _ =
                        result.fold(
                            onSuccess = { value -> future.complete(value) },
                            onFailure = { error -> future.completeExceptionally(error) },
                        )
                }
            }
        val immediate = block(continuation)
        if (immediate !== COROUTINE_SUSPENDED) {
            return immediate
        }
        return try {
            future.get()
        } catch (wrapped: ExecutionException) {
            throw wrapped.cause ?: wrapped
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        }
    }
}

/**
 * Runtime invocation bridge for registered [PortalTypeAdapter] surrogates.
 * Enforces non-null conversion results and meters [fromWire] against any active
 * [PortalReplyBudget] `ScopedValue<Meter>`.
 */
@MazewallInternal
public object PortalTypeAdapterBridge {
    private const val ADAPTER_NODE_CHARGE: Long = 96L

    @JvmStatic
    public fun toWire(
        adapter: PortalTypeAdapter<Any, Any>,
        value: Any,
    ): Any = Objects.requireNonNull(adapter.toWire(value), "PortalTypeAdapter '${adapter.id}' toWire returned null")

    @JvmStatic
    public fun fromWire(
        adapter: PortalTypeAdapter<Any, Any>,
        wire: Any,
    ): Any {
        val meter = PortalReplyBudget.current()
        if (meter != null && !meter.tryCharge(ADAPTER_NODE_CHARGE, ADAPTER_NODE_CHARGE)) {
            throw PortalMalformedPayloadException("portal reply decode budget exhausted")
        }
        return Objects.requireNonNull(adapter.fromWire(wire), "PortalTypeAdapter '${adapter.id}' fromWire returned null")
    }
}
