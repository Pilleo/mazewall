@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.testing

import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackContext
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalHandles
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalProtocolViolation
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalStateLostException
import dev.mazewall.portal.PortalTenantContext
import loopback.sample.LoopbackAssetResolver
import loopback.sample.LoopbackCallbackContract
import loopback.sample.LoopbackCallbackImpl
import loopback.sample.LoopbackEchoContract
import loopback.sample.LoopbackEchoImpl
import loopback.sample.LoopbackFidelityContract
import loopback.sample.LoopbackFidelityImpl
import loopback.sample.LoopbackGuardedValue
import loopback.sample.LoopbackGuardedValueAdapter
import loopback.sample.LoopbackHandleContract
import loopback.sample.LoopbackHandleImpl
import loopback.sample.LoopbackKeyDeniedException
import loopback.sample.LoopbackSigningMonitor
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
                assertFailsWith<PortalStateLostException> { pin.requireLive() }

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
                assertFailsWith<PortalStateLostException> { pinBefore.requireLive() }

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

                val epochBeforeUnexpected = harness.workerEpoch
                harness.injectFault(PortalLoopbackFault.UnexpectedCallbackYield)
                assertFailsWith<PortalMalformedPayloadException> { harness.service.greet("unsolicited") }
                assertEquals(epochBeforeUnexpected + 1, harness.workerEpoch)
                assertTrue(harness.protocolViolationCount >= 1L)
            }
    }

    @Test
    fun `executes real typed callbacks over loopback wire with depth guard, HOST_ABORT, violation quarantine, and faults`() {
        val options =
            PortalLoopbackOptions
                .builder()
                .typeAdapters(listOf(LoopbackGuardedValueAdapter()))
                .callbackLimits(
                    PortalCallbackLimits
                    .builder()
                    .maxCallbacksPerCall(16)
                    .maxCallbackDepth(1)
                    .build(),
                ).build()
        assertEquals(options, options.toBuilder().build())

        PortalLoopbackHarness.open(LoopbackCallbackContract::class.java, LoopbackCallbackImpl::class.java.name, options).use { harness ->
            val progress = mutableListOf<Int>()
            val sawInside = mutableListOf<Pair<Boolean, Int>>()
            val resolver =
                LoopbackAssetResolver { id ->
                    sawInside += PortalCallbackContext.isInsideWorkerCallback() to PortalCallbackContext.currentCallbackDepth()
                    "asset-$id".encodeToByteArray()
                }
            val monitor =
                object : LoopbackSigningMonitor {
                    override fun isKeyAllowed(keyId: String): Boolean = keyId == "k-ok"

                    override fun sign(
                        keyId: String,
                        digest: ByteArray,
                    ): ByteArray {
                        if (keyId != "k-ok") throw LoopbackKeyDeniedException("key-$keyId-denied\nsecret")
                        return "sig(${digest.decodeToString()})".encodeToByteArray()
                    }

                    override fun onProgress(percent: Int) {
                        progress += percent
                    }

                    override fun inspectGuarded(value: LoopbackGuardedValue): LoopbackGuardedValue = value
                }

            assertFalse(PortalCallbackContext.isInsideWorkerCallback())
            assertEquals("signed:sig(asset-doc1):doc1", harness.service.process("doc1", "k-ok", resolver, monitor))
            assertEquals(listOf(50, 100), progress)
            assertEquals(listOf(true to 1), sawInside)
            assertFalse(PortalCallbackContext.isInsideWorkerCallback())
            assertTrue(harness.recordedFrames.any { it.kind == "CallbackYield" })
            assertTrue(harness.recordedFrames.any { it.kind == "CallbackReply" })

            // Declared callback exception is sanitized (newlines stripped) and caught cleanly by worker
            assertEquals("denied:key-k-bad-deniedsecret:doc2", harness.service.process("doc2", "k-bad", resolver, monitor))

            // Undeclared host exception triggers HOST_ABORT; even if worker catches Throwable, host rethrows original exception and epoch stays intact
            val epochBeforeAbort = harness.workerEpoch
            val hostBoom =
                assertFailsWith<IllegalStateException> {
                    harness.service.swallowHostAbort { throw IllegalStateException("SECRET_DB_TOKEN") }
                }
            assertEquals("SECRET_DB_TOKEN", hostBoom.message)
            assertEquals(epochBeforeAbort, harness.workerEpoch)

            // Escaped/cached callback proxy is invalidated after call returns
            assertEquals("asset-live", harness.service.escapeCallback("capture", resolver))
            val replayResult = harness.service.escapeCallback("replay", resolver)
            assertTrue(replayResult.startsWith("blocked:"), "expected escaped callback rejection, got $replayResult")

            // PortalProtocolViolation.report inside callback quarantines worker on BOTH return and throw
            val violationsBefore = harness.protocolViolationCount
            assertFailsWith<PortalMalformedPayloadException> {
                harness.service.swallowHostAbort {
                    PortalProtocolViolation.report("callback arg violated policy")
                    ByteArray(0)
                }
            }
            assertEquals(violationsBefore + 1L, harness.protocolViolationCount)

            val thrownViolation =
                assertFailsWith<PortalMalformedPayloadException> {
                    harness.service.swallowHostAbort {
                        PortalProtocolViolation.report("callback violated before throw")
                        throw IllegalArgumentException("host boom")
                    }
                }
            assertTrue(thrownViolation.cause is IllegalArgumentException)
            assertEquals(violationsBefore + 2L, harness.protocolViolationCount)

            // PortalProtocolViolation.report inside a PortalTypeAdapter during callback arg decode must record EXACTLY +1 violation
            assertFailsWith<PortalMalformedPayloadException> {
                harness.service.process("VIOLATION", "k-ok", resolver, monitor)
            }
            assertEquals(violationsBefore + 3L, harness.protocolViolationCount)
            assertFailsWith<PortalMalformedPayloadException> {
                harness.service.process("VIOLATION_AND_THROW", "k-ok", resolver, monitor)
            }
            assertEquals(violationsBefore + 4L, harness.protocolViolationCount)

            // CallbackMalformedPayload & CallbackQuotaExceeded faults
            harness.injectFault(PortalLoopbackFault.CallbackMalformedPayload(byteArrayOf(0x7F, 0x7F)))
            assertFailsWith<PortalMalformedPayloadException> {
                harness.service.escapeCallback("capture", resolver)
            }
            harness.injectFault(PortalLoopbackFault.CallbackQuotaExceeded)
            assertFailsWith<PortalMalformedPayloadException> {
                harness.service.escapeCallback("capture", resolver)
            }
        }
    }

    @Test
    fun `enforces dual-consent maxCallbackDepth across two loopback harnesses`() {
        val depth1 =
            PortalLoopbackOptions
                .builder()
                .typeAdapters(listOf(LoopbackGuardedValueAdapter()))
                .callbackLimits(PortalCallbackLimits.builder().maxCallbackDepth(1).build())
                .build()
        val depth2 =
            PortalLoopbackOptions
                .builder()
                .typeAdapters(listOf(LoopbackGuardedValueAdapter()))
                .callbackLimits(PortalCallbackLimits.builder().maxCallbackDepth(2).build())
                .build()

        PortalLoopbackHarness.open(LoopbackCallbackContract::class.java, LoopbackCallbackImpl(), depth1).use { a1 ->
            PortalLoopbackHarness.open(LoopbackEchoContract::class.java, LoopbackEchoImpl(), depth2).use { b2 ->
                val denied =
                    assertFailsWith<PortalCallException> {
                        a1.service.swallowHostAbort { b2.service.greet("x").encodeToByteArray() }
                    }
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, denied.evidence)
                assertEquals(PortalInvocationEvidence.NOT_STARTED, (denied.cause as PortalCallException).evidence)
            }
        }

        PortalLoopbackHarness.open(LoopbackCallbackContract::class.java, LoopbackCallbackImpl(), depth2).use { a2 ->
            PortalLoopbackHarness.open(LoopbackEchoContract::class.java, LoopbackEchoImpl(), depth2).use { b2 ->
                val out =
                    a2.service.escapeCallback("capture") { id ->
                        assertEquals(1, PortalCallbackContext.currentCallbackDepth())
                        b2.service.greet(id).encodeToByteArray()
                    }
                assertEquals("hello, live", out)
            }
        }
    }

    @Test
    fun `executes @PortalHandle sessions over loopback with restart invalidation, capacity bounds, tenant check, and H-1 callback close`() {
        val impl = LoopbackHandleImpl()
        val options = PortalLoopbackOptions.builder().maxHandlesPerWorker(2).build()
        assertEquals(2, options.maxHandlesPerWorker)
        assertEquals(options, options.toBuilder().build())

        PortalLoopbackHarness.open(LoopbackHandleContract::class.java, impl, options).use { harness ->
            assertEquals(0, harness.activeHandleCount)
            val s1 = harness.service.openSession("alpha")
            assertEquals(1, harness.activeHandleCount)
            assertTrue(PortalHandles.isLive(s1))
            assertEquals(harness.workerEpoch, PortalHandles.workerEpoch(s1))
            assertEquals("alpha#1", s1.label())
            assertEquals("alpha:doc.txt", s1.readEntry("doc.txt"))
            s1.extractBlob("payload").use { blob ->
                assertEquals("alpha:payload", blob.asInputStream().use { it.readAllBytes().decodeToString() })
            }
            assertEquals("found:alpha:ok", s1.requireEntry("ok"))
            assertFailsWith<FileNotFoundException> { s1.requireEntry("missing") }

            // Capacity bound: 2nd succeeds, 3rd fails closed and closes freshly constructed guest handle
            val s2 = harness.service.openSession("beta")
            assertEquals(2, harness.activeHandleCount)
            assertFailsWith<PortalRemoteCallException> { harness.service.openSession("gamma") }
            assertEquals(2, harness.activeHandleCount)
            assertEquals(1, impl.closedCount.get(), "capacity rejection must close 3rd guest handle immediately")

            // Closing s1 frees its slot via HANDLE_RELEASE
            s1.close()
            s1.close()
            assertFalse(PortalHandles.isLive(s1))
            assertEquals(1, harness.activeHandleCount)
            assertEquals(2, impl.closedCount.get())
            assertFailsWith<PortalCallException> { s1.label() }

            // H-1: closing another handle inside a host callback never deadlocks and releases after callback
            val cbReply =
                harness.service.runCallback("close-s2") {
                    s2.close()
                    "closed".encodeToByteArray()
                }
            assertEquals("cb:closed", cbReply)
            assertEquals(0, harness.activeHandleCount)
            assertEquals(3, impl.closedCount.get())

            // simulateWorkerRestart() closes active guest handles and invalidates host handles with PortalStateLostException
            val s3 = PortalTenantContext.withTenant("t1") { harness.service.openSession("tenant") }
            assertEquals(1, harness.activeHandleCount)
            assertFailsWith<PortalCallException> {
                PortalTenantContext.withTenant("t2") { s3.label() }
            }
            val epochBefore = harness.workerEpoch
            harness.simulateWorkerRestart()
            assertEquals(epochBefore + 1, harness.workerEpoch)
            assertEquals(0, harness.activeHandleCount)
            assertEquals(4, impl.closedCount.get())
            assertFalse(PortalHandles.isLive(s3))
            val lost =
                assertFailsWith<PortalStateLostException> {
                    PortalTenantContext.withTenant("t1") { s3.label() }
                }
            assertEquals(epochBefore, lost.workerEpoch)
            s3.close() // idempotent no-op after worker restart

            // WorkerCrash and MalformedPayload faults also invalidate live handles
            val s4 = harness.service.openSession("crash-victim")
            assertEquals(1, harness.activeHandleCount)
            harness.injectFault(PortalLoopbackFault.WorkerCrash("oom"))
            assertFailsWith<PortalCallException> { s4.label() }
            assertEquals(0, harness.activeHandleCount)
            assertFailsWith<PortalStateLostException> { s4.label() }

            val s5 = harness.service.openSession("malformed-victim")
            harness.injectFault(PortalLoopbackFault.MalformedPayload(byteArrayOf(0x7F, 0x7F)))
            assertFailsWith<PortalMalformedPayloadException> { s5.label() }
            assertEquals(0, harness.activeHandleCount)
            assertFailsWith<PortalStateLostException> { s5.label() }
        }
    }
}
