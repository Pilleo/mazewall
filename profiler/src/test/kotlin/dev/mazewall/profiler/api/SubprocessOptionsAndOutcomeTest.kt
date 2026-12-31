@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.time.Duration

class SubprocessOptionsAndOutcomeTest {
    @Test
    fun `SubprocessProfileOptions builder defaults defensive copies and value semantics`() {
        val defaults = SubprocessProfileOptions.defaults()
        assertEquals(Duration.ofSeconds(60), defaults.timeout)
        assertEquals(Duration.ofSeconds(2), defaults.postExitDrainGrace)
        assertEquals(100_000, defaults.maxObservations)
        assertEquals(1024 * 1024, defaults.maxOutputBytes)
        assertEquals(SubprocessIoUringMode.DENY, defaults.ioUringMode)
        assertArrayEquals(ByteArray(0), defaults.stdinBytes)

        val input = byteArrayOf(1, 2, 3)
        val built =
            SubprocessProfileOptions
                .builder()
                .timeout(Duration.ofSeconds(5))
                .postExitDrainGrace(Duration.ZERO)
                .maxObservations(42)
                .maxOutputBytes(128)
                .stdinBytes(input)
                .ioUringMode(SubprocessIoUringMode.DENY)
                .build()
        input[0] = 99
        val returned = built.stdinBytes
        assertArrayEquals(byteArrayOf(1, 2, 3), returned)
        returned[1] = 88
        assertArrayEquals(byteArrayOf(1, 2, 3), built.stdinBytes)

        val equal =
            SubprocessProfileOptions
                .builder()
                .timeout(Duration.ofSeconds(5))
                .postExitDrainGrace(Duration.ZERO)
                .maxObservations(42)
                .maxOutputBytes(128)
                .stdinBytes(byteArrayOf(1, 2, 3))
                .ioUringMode(SubprocessIoUringMode.DENY)
                .build()
        assertEquals(built, equal)
        assertEquals(built.hashCode(), equal.hashCode())
        assertNotEquals(defaults, built)
        assertTrue(built.toString().contains("stdinBytes=3 bytes"))
    }

    @Test
    fun `SubprocessProfileOptions rejects invalid bounds`() {
        assertThrows<IllegalArgumentException> {
            SubprocessProfileOptions.builder().timeout(Duration.ZERO).build()
        }
        assertThrows<IllegalArgumentException> {
            SubprocessProfileOptions.builder().timeout(Duration.ofSeconds(-1)).build()
        }
        assertThrows<IllegalArgumentException> {
            SubprocessProfileOptions.builder().postExitDrainGrace(Duration.ofMillis(-1)).build()
        }
        assertThrows<IllegalArgumentException> {
            SubprocessProfileOptions.builder().maxObservations(0).build()
        }
        assertThrows<IllegalArgumentException> {
            SubprocessProfileOptions.builder().maxOutputBytes(0).build()
        }
    }

    @Test
    fun `SandboxedProcessOutcome copies buffers defensively and implements equals hashCode toString`() {
        val out = byteArrayOf(10, 20)
        val err = byteArrayOf(30)
        val outcome = SandboxedProcessOutcome(exitCode = 0, timedOut = false, out, err, stdoutTruncated = false, stderrTruncated = true)
        out[0] = 99
        err[0] = 88
        val readOut = outcome.stdout
        val readErr = outcome.stderr
        assertArrayEquals(byteArrayOf(10, 20), readOut)
        assertArrayEquals(byteArrayOf(30), readErr)
        readOut[0] = 77
        readErr[0] = 66
        assertArrayEquals(byteArrayOf(10, 20), outcome.stdout)
        assertArrayEquals(byteArrayOf(30), outcome.stderr)

        val same = SandboxedProcessOutcome(0, false, byteArrayOf(10, 20), byteArrayOf(30), false, true)
        val timedOut = SandboxedProcessOutcome(null, true, byteArrayOf(), byteArrayOf(), true, false)
        assertEquals(outcome, same)
        assertEquals(outcome.hashCode(), same.hashCode())
        assertNotEquals(outcome, timedOut)
        assertTrue(outcome.toString().contains("exitCode=0"))
        assertTrue(timedOut.toString().contains("exitCode=none"))
    }
}
