package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalReadyGate
import dev.mazewall.portal.spi.PortalReadyPhase
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerReady
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PortalWorkerReadyTest {
    private val generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
    private val ready = PortalWorkerReady("d".repeat(32), 123, generation)

    @Test
    fun `exact receipt backed generation record accepts`() {
        assertEquals(ready, PortalWorkerReady.accept(ready.frame(), ready))
        assertTrue(ready.frame().payload.size <= PortalChannel.MAX_CONTROL_BYTES)
    }

    @Test
    fun `direct and isolated launches reject the previous unscoped baseline`() {
        val isolated = ready.copy(isolatedLaunch = PortalIsolatedLaunchIdentity(java.util.UUID(0, 1), 456))
        for (expected in listOf(ready, isolated)) {
            val current = expected.frame()
            val oldRecord = current.payload
                .copyToByteArray()
                .toString(Charsets.US_ASCII)
                .replace(Regex("(?m)^policy=.*$"), "policy=hotspot-jit-filesystem-no-process-no-network-v2")
            val old = PortalFrame(PortalKind.Response, 0, PortalWorkerReady.METHOD, oldRecord.toByteArray(Charsets.US_ASCII), 0)
            assertThrows(IllegalArgumentException::class.java) { PortalWorkerReady.accept(old, expected) }
            assertEquals(expected, PortalWorkerReady.accept(current, expected))
        }
    }

    @Test
    fun `malformed unknown mismatched and legacy records reject`() {
        val text = ready
            .frame()
            .payload
            .copyToByteArray()
            .toString(Charsets.US_ASCII)
        val records = listOf(
            "MAZEWALL_PORTAL_WORKER_READY\n",
            text.replace("format=2", "format=1"),
            text + "extra=1\n",
            text.replace("processWide=1", "processWide=0"),
            text.replace("seccomp=1", "seccomp=0"),
            text.replace("filesystem=1", "filesystem=0"),
            text.replace("childPid=123", "childPid=0123"),
            text.replace("childPid=123", "childPid=124"),
            text.replace("session=", "unknown="),
            text.replace("a".repeat(64), "e".repeat(64)),
            text.replace("b".repeat(64), "e".repeat(64)),
            text.replace("c".repeat(64), "e".repeat(64)),
            text.replace(PortalWorkerReady.BASELINE, "other-policy"),
            text.replace("resources=none", "resources=${"e".repeat(64)}"),
            text.replace("\n", "\r\n"),
            text.removeSuffix("\n"),
            "x".repeat(PortalChannel.MAX_CONTROL_BYTES + 1),
            text.replace("session=", "session=é"),
        )
        records.forEach { record ->
            assertThrows(IllegalArgumentException::class.java, {
                PortalWorkerReady.accept(PortalFrame(PortalKind.Response, 0, PortalWorkerReady.METHOD, record.toByteArray(), 0), ready)
            }, record)
        }
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerReady.accept(PortalParentAuthorization(ready.session, ready.childPid).acknowledgement(), ready) }
        listOf(
            PortalFrame(PortalKind.Request, 0, PortalWorkerReady.METHOD, ready.frame().payload, 0),
            PortalFrame(PortalKind.Response, 1, PortalWorkerReady.METHOD, ready.frame().payload, 0),
        ).forEach { invalid -> assertThrows(IllegalArgumentException::class.java) { PortalWorkerReady.accept(invalid, ready) } }
        assertThrows(IllegalArgumentException::class.java) { PortalFrame(PortalKind.Response, 0, PortalWorkerReady.METHOD, ready.frame().payload, 1) }
    }

    @Test
    fun `required cgroup evidence and maximum PID fit strict control bound`() {
        val required = ready.copy(childPid = Long.MAX_VALUE, resources = "e".repeat(64))
        assertTrue(required.frame().payload.size <= PortalChannel.MAX_CONTROL_BYTES)
        assertEquals(required, PortalWorkerReady.accept(required.frame(), required))
    }

    @Test
    fun `late cancelled and rejected readiness cannot publish`() {
        for (matches in listOf(false, true)) {
            for (active in listOf(false, true)) {
                for (withinDeadline in listOf(false, true)) {
                    assertEquals(
                        if (matches && active && withinDeadline) PortalReadyPhase.READY else PortalReadyPhase.REJECTED,
                        PortalReadyGate.evaluate(PortalReadyPhase.WAITING, matches, active, withinDeadline),
                    )
                }
            }
        }
        assertEquals(PortalReadyPhase.REJECTED, PortalReadyGate.evaluate(PortalReadyPhase.REJECTED, true, true, true))
        assertThrows(IllegalStateException::class.java) { PortalReadyGate.evaluate(PortalReadyPhase.READY, true, true, true) }
    }

    @Test
    fun `pre-exec Landlock v4 baselines map ABI versions and reject mismatches`() {
        assertEquals(PortalWorkerReady.BASELINE_PRE_EXEC_ABI6, PortalWorkerReady.preExecBaselineForAbi(6))
        assertEquals(PortalWorkerReady.BASELINE_PRE_EXEC_ABI6, PortalWorkerReady.preExecBaselineForAbi(8))
        assertEquals(PortalWorkerReady.BASELINE_PRE_EXEC_ABI1, PortalWorkerReady.preExecBaselineForAbi(5))
        assertEquals(PortalWorkerReady.BASELINE_PRE_EXEC_ABI1, PortalWorkerReady.preExecBaselineForAbi(1))
        assertEquals(PortalWorkerReady.BASELINE_PRE_EXEC_SCRATCH_ABI6, PortalWorkerReady.preExecBaselineForAbi(6, allowScratchFsWrites = true))
        assertEquals(PortalWorkerReady.BASELINE_PRE_EXEC_SCRATCH_ABI1, PortalWorkerReady.preExecBaselineForAbi(5, allowScratchFsWrites = true))

        val abi6Ready = ready.copy(policyBaseline = PortalWorkerReady.BASELINE_PRE_EXEC_ABI6)
        val abi1Ready = ready.copy(policyBaseline = PortalWorkerReady.BASELINE_PRE_EXEC_ABI1)
        val scratchAbi6Ready = ready.copy(policyBaseline = PortalWorkerReady.BASELINE_PRE_EXEC_SCRATCH_ABI6)
        val scratchAbi1Ready = ready.copy(policyBaseline = PortalWorkerReady.BASELINE_PRE_EXEC_SCRATCH_ABI1)
        assertEquals(abi6Ready, PortalWorkerReady.accept(abi6Ready.frame(), abi6Ready))
        assertEquals(abi1Ready, PortalWorkerReady.accept(abi1Ready.frame(), abi1Ready))
        assertEquals(scratchAbi6Ready, PortalWorkerReady.accept(scratchAbi6Ready.frame(), scratchAbi6Ready))
        assertEquals(scratchAbi1Ready, PortalWorkerReady.accept(scratchAbi1Ready.frame(), scratchAbi1Ready))
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerReady.accept(abi1Ready.frame(), abi6Ready) }
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerReady.accept(abi6Ready.frame(), scratchAbi6Ready) }
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerReady.accept(scratchAbi1Ready.frame(), scratchAbi6Ready) }
        assertThrows(IllegalArgumentException::class.java) { PortalWorkerReady.accept(abi6Ready.frame(), ready) }
        assertThrows(IllegalArgumentException::class.java) { ready.copy(policyBaseline = "unknown-v99") }
    }
}
