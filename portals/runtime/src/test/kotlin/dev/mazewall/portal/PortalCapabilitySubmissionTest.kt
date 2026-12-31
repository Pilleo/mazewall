package dev.mazewall.portal

import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.internal.PortalOperationOwner
import dev.mazewall.portal.internal.PortalRequestByteBudget
import dev.mazewall.portal.internal.PortalSnapshotResources
import dev.mazewall.portal.spi.PortalGrantIssuer
import dev.mazewall.portal.spi.PortalGrantProvenance
import dev.mazewall.portal.spi.PortalGrantTransfer
import dev.mazewall.portal.spi.openGrantedRead
import dev.mazewall.portal.wire.PortalMethod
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
    fun `scoped grants preserve issuer root and recipient through duplication`(
        @TempDir dir: Path,
    ) {
        Files.writeString(dir.resolve("input"), "abc")
        val documents = PortalGrantRootId("documents")
        val otherRoot = PortalGrantRootId("other")
        val digest = PortalServiceId("digest")
        val otherService = PortalServiceId("other")
        val issuer = PortalGrantIssuer()
        val foreign = PortalGrantIssuer()
        val method = PortalMethod.Generated(1_234)
        val selected = PortalGrantTransfer(issuer, digest, method, listOf(documents))
        val rejected = listOf(
            PortalGrantProvenance(issuer, otherRoot, digest),
            PortalGrantProvenance(issuer, documents, otherService),
            PortalGrantProvenance(foreign, documents, digest),
            null,
        )
        for (provenance in rejected) {
            openGrantedRead(dir, "input", provenance).use { grant ->
                val failure = assertFailsWith<PortalCallException> {
                    selected.run { PortalGrantTransfer.verify(issuer, method, listOf(grant)) }
                }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, failure.evidence)
                assertEquals(3, grant.read(ByteArray(3)))
            }
        }

        val matching = PortalGrantProvenance(issuer, documents, digest)
        val duplicate = openGrantedRead(dir, "input", matching).use { grant ->
            grant.duplicateUntil(Deadline.afterMillis(5_000)) { false }
        }
        duplicate.use { grant ->
            assertFailsWith<PortalCallException> { PortalGrantTransfer.verify(null, method, listOf(grant)) }
            assertFailsWith<PortalCallException> {
                selected.run { PortalGrantTransfer.verify(issuer, PortalMethod.Echo, listOf(grant)) }
            }
            selected.run { PortalGrantTransfer.verify(issuer, method, listOf(grant)) }
            assertEquals(3, grant.read(ByteArray(3)))
        }
    }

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
                group.reserve(8).retire()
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
                group.reserve(8).retire()
            } finally {
                owner.stop()
                owner.await(Deadline.afterMillis(5_000))
                LinuxNative.setEngine(native)
            }
        }
    }
}
