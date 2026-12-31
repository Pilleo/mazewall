package dev.mazewall.seccomp

import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.seccomp.BpfInstruction.Comparison
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class BpfSymbolic64BitGateTest {
    private val arch = Arch.AMD64
    private val denyErrno1 = BpfInstruction.Ret(SeccompAction.ACT_ERRNO(1))
    private val allow = BpfInstruction.Ret(SeccompAction.ACT_ALLOW)

    @Test
    fun `detects vacuous ALU_AND 0 and dead conditional branch`() {
        val program =
            listOf(
                BpfInstruction.Ld(BpfSymbolicVerifier.argLoOffset(0)),
                BpfInstruction.Alu(0), // vacuous ALU_AND 0
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 1, k = 1), // always false
                denyErrno1,
                allow,
            )
        assertEquals(listOf(1), BpfSymbolicVerifier.findVacuousAluAndZero(program))
        assertEquals(listOf(2), BpfSymbolicVerifier.findDeadConditionalBranches(program))
    }

    @Test
    fun `enforces ULONG64 argHi inspection`() {
        val nr = 100
        val loOnly =
            listOf(
                BpfInstruction.Ld(0), // nr
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 3, k = nr),
                BpfInstruction.Ld(BpfSymbolicVerifier.argLoOffset(0)),
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 1, k = 7),
                denyErrno1,
                allow,
            )
        val loPaths = BpfSymbolicVerifier.extractPaths(loOnly)
        assertFalse(BpfSymbolicVerifier.inspectsArgHi(loPaths, arch, nr, argIndex = 0))

        val withHi =
            listOf(
                BpfInstruction.Ld(0), // nr
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 5, k = nr),
                BpfInstruction.Ld(BpfSymbolicVerifier.argHiOffset(0)),
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 3, k = 0),
                BpfInstruction.Ld(BpfSymbolicVerifier.argLoOffset(0)),
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 1, k = 7),
                denyErrno1,
                allow,
            )
        val hiPaths = BpfSymbolicVerifier.extractPaths(withHi)
        assertTrue(BpfSymbolicVerifier.inspectsArgHi(hiPaths, arch, nr, argIndex = 0))
    }

    @Test
    fun `verifies INT32 truncation monotonicity rejects argHi-sensitive filters`() {
        val nr = 200
        val monotonic =
            listOf(
                BpfInstruction.Ld(0), // nr
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 3, k = nr),
                BpfInstruction.Ld(BpfSymbolicVerifier.argLoOffset(0)),
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 1, k = 42),
                denyErrno1,
                allow,
            )
        assertTrue(BpfSymbolicVerifier.isInt32TruncationMonotonic(monotonic, arch, nr, 0, listOf(0, 42, -1)))

        val nonMonotonic =
            listOf(
                BpfInstruction.Ld(0), // nr
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 5, k = nr),
                BpfInstruction.Ld(BpfSymbolicVerifier.argHiOffset(0)),
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 3, k = 0),
                BpfInstruction.Ld(BpfSymbolicVerifier.argLoOffset(0)),
                BpfInstruction.Jmp(Comparison.EQUAL, jt = 0, jf = 1, k = 42),
                denyErrno1,
                allow,
            )
        assertFalse(BpfSymbolicVerifier.isInt32TruncationMonotonic(nonMonotonic, arch, nr, 0, listOf(42)))
    }
}
