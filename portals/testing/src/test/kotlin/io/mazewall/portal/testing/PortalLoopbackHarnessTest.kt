@file:OptIn(
    io.mazewall.enforcer.api.MazewallExperimental::class,
    io.mazewall.platform.lifecycle.MazewallInternal::class,
)

package io.mazewall.portal.testing

import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalRemoteCallException
import io.mazewall.portal.PortalStateLostException
import loopback.sample.LoopbackEchoContract
import loopback.sample.LoopbackEchoImpl
import loopback.sample.LoopbackFidelityContract
import loopback.sample.LoopbackFidelityImpl
import loopback.sample.LoopbackGuardedValue
import loopback.sample.LoopbackGuardedValueAdapter
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.text.ParseException
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalLoopbackHarnessTest {
    @Test
    fun `round-trips real synthesized stub and codec over in-memory frame queue`() {
        PortalLoopbackHarness
            .open(LoopbackEchoContract::class.java, LoopbackEchoImpl::class.java.name)
            .use { harness ->
                assertEquals("hello, mazewall", harness.service.greet("mazewall"))
                assertEquals(1, harness.callCount)
                assertEquals(2, harness.recordedFrames.size)
                assertEquals("Request", harness.recordedFrames[0].kind)
                assertEquals("Response", harness.recordedFrames[1].kind)
            }
    }

    @Test
    fun `open overload accepts direct test fake instance`() {
        val calls = AtomicInteger(0)
        val fake =
            object : LoopbackEchoContract {
                override fun greet(name: String): String = "fake#${calls.incrementAndGet()}:$name"
            }
        PortalLoopbackHarness.open(LoopbackEchoContract::class.java, fake).use { harness ->
            assertEquals("fake#1:ada", harness.service.greet("ada"))
            assertEquals("fake#2:grace", harness.service.greet("grace"))
            assertEquals(2, harness.callCount)
            assertEquals(2, calls.get())
        }
    }

    @Test
    fun `maps declared checked exceptions via PortalDeclaredExceptionMapper and preserves bounded stackSummary`() {
        PortalLoopbackHarness
            .open(
                contract = LoopbackFidelityContract::class.java,
                implementation = LoopbackFidelityImpl(),
                typeAdapters = listOf(LoopbackGuardedValueAdapter()),
            ).use { harness ->
                val parse = assertFailsWith<ParseException> { harness.service.parse("oops") }
                assertEquals("bad token: oops", parse.message)

                val notFound = assertFailsWith<FileNotFoundException> { harness.service.readFile("missing") }
                assertEquals("missing entry", notFound.message)

                val io = assertFailsWith<IOException> { harness.service.readFile("disk") }
                assertEquals(IOException::class.java, io::class.java)
                assertEquals("io failure", io.message)

                val undeclared = assertFailsWith<PortalRemoteCallException> { harness.service.parse("undeclared") }
                assertEquals(-1, undeclared.declaredIndex)
                assertEquals(IllegalStateException::class.java.name, undeclared.remoteType)
                assertEquals("undeclared boom", undeclared.remoteMessage)
                assertTrue(undeclared.stackSummary.isNotEmpty(), "expected non-empty stackSummary")
                assertTrue(undeclared.stackSummary.size <= 16, "expected bounded stackSummary <= 16 frames")
            }
    }

    @Test
    fun `binds PortalProtocolViolationContext frame in loopback reply validation`() {
        PortalLoopbackHarness
            .open(
                contract = LoopbackFidelityContract::class.java,
                implementation = LoopbackFidelityImpl(),
                typeAdapters = listOf(LoopbackGuardedValueAdapter()),
            ).use { harness ->
                assertEquals(LoopbackGuardedValue.of("ok"), harness.service.checkValue("ok"))
                val epochBefore = harness.workerEpoch
                val pin = harness.createHandlePin(slotId = 1)

                // Ordinary host failure without report() does not quarantine or bump workerEpoch.
                assertFailsWith<IllegalArgumentException> {
                    harness.service.checkValue("HOST_FAILURE")
                }
                assertEquals(epochBefore, harness.workerEpoch)
                assertEquals(0L, harness.protocolViolationCount)

                // Semantic protocol violation via PortalProtocolViolation.report() throws PortalMalformedPayloadException and bumps epoch.
                val violation =
                    assertFailsWith<PortalMalformedPayloadException> {
                        harness.service.checkValue("VIOLATION")
                    }
                assertTrue(violation.message.orEmpty().contains("loopback adapter detected protocol violation"))
                assertEquals(epochBefore + 1, harness.workerEpoch)
                assertEquals(1L, harness.protocolViolationCount)
                assertFailsWith<PortalCallException> { pin.requireLive() }

                // report() followed by host throw still escalates to PortalMalformedPayloadException with cause preserved.
                val violationWithCause =
                    assertFailsWith<PortalMalformedPayloadException> {
                        harness.service.checkValue("VIOLATION_AND_THROW")
                    }
                assertTrue(violationWithCause.cause is IllegalArgumentException)
                assertEquals(2L, harness.protocolViolationCount)
            }
    }

    @Test
    fun `openReadOnly grants Capability ReadFd and removes 8 MiB ceiling for PortalBlob`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val file = Files.writeString(tempDir.resolve("doc.txt"), "loopback-read-fd-payload")
        val symlink = Files.createSymbolicLink(tempDir.resolve("link.txt"), file)

        PortalLoopbackHarness
            .open(
                contract = LoopbackFidelityContract::class.java,
                implementation = LoopbackFidelityImpl(),
                typeAdapters = listOf(LoopbackGuardedValueAdapter()),
            ).use { harness ->
                harness.openReadOnly(file).use { fd ->
                    assertEquals("loopback-read-fd-payload", harness.service.readGrant(fd))
                    // Reusing the same ReadFd succeeds with an independent file offset, matching ProcessBroker.
                    assertEquals("loopback-read-fd-payload", harness.service.readGrant(fd))
                }
                // Symlinks and directories fail closed.
                assertFailsWith<Exception> { harness.openReadOnly(symlink).close() }
                assertFailsWith<Exception> { harness.openReadOnly(tempDir).close() }

                // > 8 MiB PortalBlob passes through sealed memfd auxiliary descriptor without hitting the 8 MiB inline ceiling.
                val nineMiB = ByteArray(9 * 1024 * 1024) { (it and 0x7F).toByte() }
                PortalBlob.fromBytes(nineMiB).use { blob ->
                    assertEquals(nineMiB.size.toLong(), harness.service.measureBlob(blob))
                }

                // > 8 MiB outbound PortalBlob returns through broker-minted memfd with zero inline limit failure.
                val outboundSize = 9 * 1024 * 1024
                harness.service.produceBlob(outboundSize).use { outBlob ->
                    assertEquals(outboundSize.toLong(), outBlob.sizeBytes)
                    val readOnly = outBlob.asReadOnlyByteBuffer()
                    assertTrue(readOnly.isReadOnly)
                    assertEquals(outboundSize, readOnly.remaining())
                    assertEquals(((0 * 31) xor 0).toByte(), readOnly.get(0))
                    val lastIdx = outboundSize - 1
                    assertEquals(((lastIdx * 31) xor (lastIdx ushr 8)).toByte(), readOnly.get(lastIdx))
                }

                // Inbound + outbound PortalBlob round-trip in a single RPC.
                val sample = "loopback-outbound-roundtrip".encodeToByteArray()
                PortalBlob.fromBytes(sample).use { input ->
                    harness.service.transformBlob(input).use { output ->
                        val actual = output.asInputStream().use { it.readAllBytes() }
                        val expected = ByteArray(sample.size) { index -> (sample[index].toInt() xor 0x5A).toByte() }
                        assertTrue(actual.contentEquals(expected))
                    }
                }
            }
    }

    @Test
    fun `injects UnknownCompletion, WorkerCrash, MalformedPayload, StateLost, and CallbackReentrancy`() {
        PortalLoopbackHarness
            .open(LoopbackEchoContract::class.java, LoopbackEchoImpl::class.java.name)
            .use { harness ->
                val pinBefore = harness.createHandlePin(slotId = 7)
                assertEquals(harness.workerEpoch, pinBefore.requireLive().workerEpoch)

                harness.injectFault(PortalLoopbackFault.UnknownCompletion)
                val unknown = assertFailsWith<PortalCallException> { harness.service.greet("a") }
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, unknown.evidence)

                harness.injectFault(PortalLoopbackFault.WorkerCrash("boom"))
                val crash = assertFailsWith<PortalCallException> { harness.service.greet("b") }
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, crash.evidence)
                assertFailsWith<PortalCallException> { pinBefore.requireLive() }

                harness.injectFault(PortalLoopbackFault.MalformedPayload(byteArrayOf(0x7F, 0x7F)))
                assertFailsWith<PortalMalformedPayloadException> { harness.service.greet("c") }

                harness.injectFault(PortalLoopbackFault.CallbackReentrancy)
                val reentrant = assertFailsWith<PortalCallException> { harness.service.greet("d") }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, reentrant.evidence)

                harness.injectFault(PortalLoopbackFault.StateLost)
                assertTrue(harness.isStateLost)
                assertFailsWith<PortalStateLostException> { harness.service.greet("e") }
                assertFailsWith<PortalStateLostException> { harness.service.greet("f") }

                harness.resetStateLost()
                assertFalse(harness.isStateLost)
                assertEquals("hello, recovered", harness.service.greet("recovered"))
            }
    }
}
