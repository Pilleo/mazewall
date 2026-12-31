package dev.mazewall.execution

import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.enforcer.api.execution.awaitExecutionEnd
import dev.mazewall.enforcer.api.execution.awaitResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import java.util.concurrent.CompletableFuture
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class InvocationHandleCoroutinesTest {
    @Test
    fun `result and end complete independently and a completed handle does not cancel`() =
        runBlocking {
        val handle = FakeHandle()
        val result = async(start = CoroutineStart.UNDISPATCHED) { handle.awaitResult() }
        val end = async(start = CoroutineStart.UNDISPATCHED) { handle.awaitExecutionEnd() }
        assertFalse(result.isCompleted)
        assertFalse(end.isCompleted)
        handle.delivery.complete("done")
        assertEquals("done", result.await())
        assertFalse(end.isCompleted)
        assertEquals(0, handle.cancellations)
        handle.ended.complete(ExecutionEnd.Finished(null))
        assertEquals(ExecutionEnd.Finished(null), end.await())
    }

    @Test
    fun `cancelling a result wait requests cancellation once and leaves execution end unsettled`() =
        runBlocking {
        val handle = FakeHandle()
        val result = async(start = CoroutineStart.UNDISPATCHED) { handle.awaitResult() }
        val end = async(start = CoroutineStart.UNDISPATCHED) { handle.awaitExecutionEnd() }
        result.cancel()
        result.join()
        assertEquals(1, handle.cancellations)
        assertFalse(handle.ended.isDone)
        assertFalse(end.isCompleted)
        end.cancel()
        end.join()
        assertEquals(1, handle.cancellations)
        assertFalse(handle.ended.isDone)
    }

    @Test
    fun `a failed cancellation request stays on the result waiter`() =
        runBlocking {
        val fatal = AssertionError("request failed")
        val handle = FakeHandle(fatal)
        val observed = CompletableFuture<Throwable>()
        val waiter = async(start = CoroutineStart.UNDISPATCHED) {
            try {
                handle.awaitResult()
                observed.completeExceptionally(AssertionError("expected awaitResult failure"))
            } catch (failure: AssertionError) {
                observed.complete(failure)
            }
        }
        waiter.cancel()
        waiter.join()
        assertTrue(observed.isDone)
        val failure = observed.join()
        assertSame(fatal, failure)
        assertTrue(failure!!.suppressed.single() is CancellationException)
        assertEquals(1, handle.cancellations)
        assertFalse(handle.ended.isDone)
    }

    private class FakeHandle(
        private val cancellationFailure: Throwable? = null,
    ) : InvocationHandle<String> {
        val delivery = CompletableFuture<String>()
        val ended = CompletableFuture<ExecutionEnd>()
        var cancellations = 0

        override fun result() = delivery.minimalCompletionStage()

        override fun executionEnd() = ended.minimalCompletionStage()

        override fun requestCancellation(): CancellationDisposition {
            cancellations++
            cancellationFailure?.let { throw it }
            return CancellationDisposition.REQUESTED
        }
    }
}
