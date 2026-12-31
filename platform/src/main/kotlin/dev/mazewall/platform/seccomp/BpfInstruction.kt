package dev.mazewall.platform.seccomp

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.SeccompAction

private const val SECCOMP_DATA_SIZE = 64

/**
 * The supported classic-BPF subset; opcodes cannot contradict their operands.
 *
 * Uses `Short`/`Int` with `init { require(...) }` + static/symbolic verifiers rather than Kotlin
 * unsigned value classes (`UByte`/`UInt`) to preserve clean FFM/JVM ABI (see `.agents/CODE_QUALITY.md`).
 */
@MazewallInternal
public sealed interface BpfInstruction {
    public val code: Short
    public val jt: Short get() = 0
    public val jf: Short get() = 0
    public val k: Int

    /** Native-endian, aligned 32-bit load from the 64-byte seccomp_data structure. */
    public data class Ld(
        override val k: Int,
    ) : BpfInstruction {
        override val code: Short get() = 0x20

        init {
            require(k in 0 until SECCOMP_DATA_SIZE && k % Int.SIZE_BYTES == 0) { "Invalid seccomp_data word offset: $k" }
        }
    }

    public enum class Comparison(
        public val code: Short,
    ) {
        EQUAL(0x15),
        GREATER_THAN(0x25),
        BITS_SET(0x45),
    }

    public data class Jmp(
        val comparison: Comparison,
        override val jt: Short,
        override val jf: Short,
        override val k: Int,
    ) : BpfInstruction {
        override val code: Short get() = comparison.code

        init {
            require(jt in 0..MAX_OFFSET) { "jt offset must be an unsigned 8-bit value (0-255), got $jt" }
            require(jf in 0..MAX_OFFSET) { "jf offset must be an unsigned 8-bit value (0-255), got $jf" }
        }

        public companion object {
            public const val MAX_OFFSET: Int = 255
        }
    }

    /** JA uses k, never jt/jf. Program verification bounds it against the actual size. */
    public data class Ja(
        override val k: Int,
    ) : BpfInstruction {
        override val code: Short get() = 0x05

        init {
            require(k >= 0) { "JA offset must be nonnegative, got $k" }
        }
    }

    public data class Ret(
        val action: SeccompAction,
    ) : BpfInstruction {
        override val code: Short get() = 0x06
        override val k: Int get() = action.toKernelReturnCode()
    }

    public data class Alu(
        override val k: Int,
    ) : BpfInstruction {
        override val code: Short get() = 0x54
    }
}
