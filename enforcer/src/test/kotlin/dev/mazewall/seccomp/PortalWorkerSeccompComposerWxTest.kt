package dev.mazewall.seccomp

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class PortalWorkerSeccompComposerWxTest {
    private val selfPid = 7777

    private companion object {
        const val PROT_READ = 0x1L
        const val PROT_WRITE = 0x2L
        const val PROT_EXEC = 0x4L
        const val MAP_PRIVATE = 0x02L
        const val MAP_ANONYMOUS = 0x20L
        const val HIGH_WORD_SPOOF = 1L shl 32

        @JvmStatic
        fun arches(): Stream<Arch> = Stream.of(Arch.AMD64, Arch.AARCH64)
    }

    private fun eperm(): Int = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM

    @ParameterizedTest
    @MethodSource("arches")
    fun `allowMmapExec false enforces strict W^X on mmap mprotect and pkey_mprotect`(arch: Arch) {
        val insns = PortalWorkerSeccompComposer.compile(arch, selfPid, allowMmapExec = false).instructions
        val paths = BpfSymbolicVerifier.extractPaths(insns)

        val mmapNr = Syscall.MMAP.numberFor(arch)
        val mprotectNr = Syscall.MPROTECT.numberFor(arch)
        val pkeyMprotectNr = Syscall.PKEY_MPROTECT.numberFor(arch)

        assertTrue(mmapNr >= 0)
        assertTrue(mprotectNr >= 0)
        assertTrue(pkeyMprotectNr >= 0)

        assertEquals(
            setOf(NativeConstants.SECCOMP_RET_ALLOW, eperm()),
            BpfSymbolicVerifier.possibleVerdictsFor(paths, arch, mmapNr),
        )
        assertEquals(
            setOf(NativeConstants.SECCOMP_RET_ALLOW, eperm()),
            BpfSymbolicVerifier.possibleVerdictsFor(paths, arch, mprotectNr),
        )
        assertEquals(
            setOf(NativeConstants.SECCOMP_RET_ALLOW, eperm()),
            BpfSymbolicVerifier.possibleVerdictsFor(paths, arch, pkeyMprotectNr),
        )

        // mmap(..., PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, ...) -> EPERM
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                mmapNr,
                longArrayOf(0L, 4096L, PROT_READ or PROT_EXEC, MAP_PRIVATE or MAP_ANONYMOUS, -1L, 0L),
            ),
        )
        // mmap(..., PROT_READ | PROT_EXEC, MAP_PRIVATE, ...) -> EPERM
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                mmapNr,
                longArrayOf(0L, 4096L, PROT_READ or PROT_EXEC, MAP_PRIVATE, 3L, 0L),
            ),
        )
        // mmap(..., PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, ...) -> ALLOW
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                mmapNr,
                longArrayOf(0L, 4096L, PROT_READ or PROT_WRITE, MAP_PRIVATE or MAP_ANONYMOUS, -1L, 0L),
            ),
        )
        // mprotect(..., PROT_EXEC) -> EPERM; mprotect(..., PROT_READ | PROT_WRITE) -> ALLOW
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(insns, arch, mprotectNr, longArrayOf(0L, 4096L, PROT_EXEC)),
        )
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSymbolicVerifier.verdictForExact(insns, arch, mprotectNr, longArrayOf(0L, 4096L, PROT_READ or PROT_WRITE)),
        )
        // pkey_mprotect(..., PROT_EXEC) -> EPERM; pkey_mprotect(..., PROT_READ) -> ALLOW
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(insns, arch, pkeyMprotectNr, longArrayOf(0L, 4096L, PROT_EXEC, 0L)),
        )
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSymbolicVerifier.verdictForExact(insns, arch, pkeyMprotectNr, longArrayOf(0L, 4096L, PROT_READ, 0L)),
        )
        // argHi(2) != 0 -> EPERM on mmap, mprotect, and pkey_mprotect
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                mmapNr,
                longArrayOf(0L, 4096L, HIGH_WORD_SPOOF or PROT_READ, MAP_PRIVATE or MAP_ANONYMOUS, -1L, 0L),
            ),
        )
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                mprotectNr,
                longArrayOf(0L, 4096L, HIGH_WORD_SPOOF or PROT_READ),
            ),
        )
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                pkeyMprotectNr,
                longArrayOf(0L, 4096L, HIGH_WORD_SPOOF or PROT_READ, 0L),
            ),
        )
        // personality(READ_IMPLIES_EXEC) -> EPERM
        val personalityNr = Syscall.PERSONALITY.numberFor(arch)
        assertTrue(personalityNr >= 0)
        assertEquals(
            eperm(),
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                personalityNr,
                longArrayOf(0x0400000L),
            ),
        )
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `allowMmapExec true default still allows mmap PROT_READ PROT_EXEC for HotSpot JIT`(arch: Arch) {
        val insns = PortalWorkerSeccompComposer.compile(arch, selfPid).instructions
        val paths = BpfSymbolicVerifier.extractPaths(insns)
        val mmapNr = Syscall.MMAP.numberFor(arch)

        assertEquals(
            setOf(NativeConstants.SECCOMP_RET_ALLOW),
            BpfSymbolicVerifier.possibleVerdictsFor(paths, arch, mmapNr),
        )
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSymbolicVerifier.verdictForExact(
                insns,
                arch,
                mmapNr,
                longArrayOf(0L, 4096L, PROT_READ or PROT_EXEC, MAP_PRIVATE or MAP_ANONYMOUS, -1L, 0L),
            ),
        )
    }
}
