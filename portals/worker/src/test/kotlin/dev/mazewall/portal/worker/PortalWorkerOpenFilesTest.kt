package dev.mazewall.portal.worker

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.portal.spi.PortalOpenFileLimit
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class PortalWorkerOpenFilesTest {
    @Test
    fun `cap is parsed only in the broker resource prefix`() {
        val flag = PortalOpenFileLimit.ARGUMENT
        assertNull(PortalWorkerOpenFiles.parse(arrayOf("/socket", "--worker-group", flag)))
        assertEquals(128, PortalWorkerOpenFiles.parse(arrayOf("/socket", flag, "128", "--worker-group", flag)))
    }

    @ParameterizedTest(name = "rejects invalid prefix limit ({0})")
    @MethodSource("invalidPrefixArgs")
    fun `missing invalid or duplicate prefix limits are rejected`(
        label: String,
        args: Array<String>,
    ) {
        assertFailsWith<IllegalArgumentException>(label) {
            PortalWorkerOpenFiles.parse(args)
        }
    }

    @Test
    fun `disableCoreDumps delegates to native engine and propagates errors`() {
        val snapshot = LinuxNative.snapshot()
        var called = 0
        var fail = false
        val engine =
            object : NativeEngine by snapshot {
                override val process =
                    object : NativeProcess by snapshot.process {
                        override fun disableCoreDumps(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            called++
                            return if (fail) {
                                LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                    }
            }
        PortalWorkerOpenFiles.disableCoreDumps(engine)
        assertEquals(1, called)

        fail = true
        assertFailsWith<RuntimeException> {
            PortalWorkerOpenFiles.disableCoreDumps(engine)
        }
        assertEquals(2, called)
    }

    @Test
    fun `apply returns null when no cap flag is present`() {
        assertNull(PortalWorkerOpenFiles.apply(arrayOf("/socket")))
        assertNull(PortalWorkerOpenFiles.applyLimit(null))
    }

    @Test
    fun `apply clamps soft and hard limits to inherited bounds and propagates errors`() {
        val snapshot = LinuxNative.snapshot()
        var recordedSoft = -1L
        var recordedHard = -1L
        var failSet = false
        LinuxNative.setEngine(
            object : NativeEngine by snapshot {
                override val process =
                    object : NativeProcess by snapshot.process {
                        override fun getOpenFileLimit(softAndHardOut: ManagedSegment): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            softAndHardOut.writeLong(0L, 64L)
                            softAndHardOut.writeLong(Long.SIZE_BYTES.toLong(), 256L)
                            return LinuxNative.SyscallResult.Success(0L)
                        }

                        override fun setOpenFileLimit(
                            soft: Long,
                            hard: Long,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            recordedSoft = soft
                            recordedHard = hard
                            return if (failSet) {
                                LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                    }
            },
        )
        try {
            val flag = PortalOpenFileLimit.ARGUMENT
            assertEquals(128, PortalWorkerOpenFiles.apply(arrayOf("/socket", flag, "128")))
            assertEquals(64L, recordedSoft)
            assertEquals(128L, recordedHard)

            failSet = true
            assertFailsWith<RuntimeException> {
                PortalWorkerOpenFiles.apply(arrayOf("/socket", flag, "128"))
            }
        } finally {
            LinuxNative.setEngine(snapshot)
        }
    }

    private companion object {
        @JvmStatic
        fun invalidPrefixArgs(): Stream<Arguments> {
            val flag = PortalOpenFileLimit.ARGUMENT
            return Stream.of(
                Arguments.of("missing-value", arrayOf("/socket", flag)),
                Arguments.of("leading-zero", arrayOf("/socket", flag, "0128")),
                Arguments.of("duplicate", arrayOf("/socket", flag, "128", flag, "256")),
                Arguments.of("zero", arrayOf("/socket", flag, "0")),
                Arguments.of("negative", arrayOf("/socket", flag, "-1")),
            )
        }
    }
}
