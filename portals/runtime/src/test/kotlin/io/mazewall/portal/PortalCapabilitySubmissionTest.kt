package io.mazewall.portal

import io.mazewall.enforcer.api.execution.CancellationDisposition
import io.mazewall.enforcer.api.execution.ExecutionEnd
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.native.LinuxNative
import io.mazewall.platform.native.NativeEngine
import io.mazewall.platform.native.NativeFileSystem
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PortalCapabilitySubmissionTest {
    @Test
    fun `a duplicated grant remains usable after the original closes`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("input"), "abc")
        val duplicate = openGrantedRead(dir, "input").use {
            it.duplicateUntil(Deadline.afterMillis(5_000)) { false }
        }
        duplicate.use {
            val buffer = ByteArray(3)
            assertEquals(3, it.read(buffer))
            assertEquals("abc", buffer.decodeToString())
        }
    }

    @Test
    fun `partial acquisition keeps the first duplicate reachable for retirement`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("first"), "a")
        Files.writeString(dir.resolve("second"), "b")
        val group = PortalRequestByteBudget(PortalSubmissionLimits(8, 8)).group()
        val resources = PortalSnapshotResources(group.reserve(8), Deadline.afterMillis(5_000))
        openGrantedRead(dir, "first").use { first ->
            val closed = openGrantedRead(dir, "second")
            closed.close()
            try {
                assertFailsWith<IllegalStateException> {
                    resources.duplicate(listOf(first, closed)) { false }
                }
                val duplicate = resources.grants.single()
                assertFalse(duplicate.isRetired)
                assertFailsWith<PortalCallException> { group.reserve(1) }
                assertTrue(resources.retire().complete)
                assertTrue(duplicate.isRetired)
                assertFalse(first.isRetired)
                group.reserve(8).close()
            } finally {
                resources.retire()
            }
        }
    }

    @Test
    fun `failed pre-dispatch retirement keeps admission and execution end owned until retry`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("input"), "abc")
        val owner = PortalOperationOwner(Any(), PortalRuntimeLimits(maxAdmissions = 1))
        val group = PortalRequestByteBudget(PortalSubmissionLimits(8, 8)).group()
        val failure = IOException("close could not reach the native boundary")
        val native = LinuxNative.snapshot()
        var duplicateNumber = -1
        var closeAttempts = 0
        openGrantedRead(dir, "input").use { original ->
            LinuxNative.setEngine(object : NativeEngine by native {
                override val fileSystem = object : NativeFileSystem by native.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (fd.value == duplicateNumber && ++closeAttempts == 1) throw failure
                        return native.fileSystem.close(fd)
                    }
                }
            })
            try {
                val rejected = owner.submitSnapshot<Unit, PortalSnapshotResources>(
                    { PortalSnapshotResources(group.reserve(8), it) },
                    retire = PortalSnapshotResources::retire,
                ) { resources ->
                    resources.duplicate(listOf(original)) { false }
                    duplicateNumber = resources.grants.single().borrow { it.value }
                    error("encoder rejected input")
                }
                assertFalse(rejected.executionEnd().toCompletableFuture().isDone)
                assertEquals(CancellationDisposition.REQUESTED, rejected.requestCancellation())
                assertEquals(1, owner.unfinishedInvocations())
                assertEquals(1, closeAttempts)
                assertFailsWith<PortalCallException> { group.reserve(1) }
                owner.stop()
                assertTrue(owner.await(Deadline.afterMillis(5_000)))
                val end = assertIs<ExecutionEnd.NotStarted>(rejected.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertTrue(failure in end.failure.suppressed)
                assertEquals(CancellationDisposition.ALREADY_ENDED, rejected.requestCancellation())
                assertEquals(0, owner.unfinishedInvocations())
                assertEquals(2, closeAttempts)
                assertEquals(3, original.read(ByteArray(3)))
                group.reserve(8).close()
            } finally {
                owner.stop()
                owner.await(Deadline.afterMillis(5_000))
                LinuxNative.setEngine(native)
            }
        }
    }
}
