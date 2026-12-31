// @ref: docs/architecture/portals.md
package dev.mazewall.portal.spi

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.subprocess.ElfDynamicDependencies
import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import java.nio.file.Path

/**
 * Shared ELF64 `PT_INTERP` and `DT_NEEDED` surface verifier for Path A GraalVM Native Image
 * portal worker binaries, reused by both runtime attestation and `:portals:codegen` build preflight.
 */
@MazewallInternal
public object PortalNativeImageElfCheck {
    public val ALLOWED_STANDARD_INTERPRETERS: Set<String> =
        java.util.Set.copyOf(
            setOf(
                "/lib64/ld-linux-x86-64.so.2",
                "/lib/ld-linux-aarch64.so.1",
            ),
        )

    public val BASELINE_NATIVE_IMAGE_DEPENDENCIES: Set<String> =
        java.util.Set.copyOf(
            setOf(
                "libc.so.6",
                "libm.so.6",
                "libpthread.so.0",
                "libdl.so.2",
                "librt.so.1",
                "libz.so.1",
                "libgcc_s.so.1",
                "ld-linux-x86-64.so.2",
                "ld-linux-aarch64.so.1",
            ),
        )

    /**
     * Parses [elfFile] with [ElfDynamicDependencyParser] (rejecting symlinks, non-ELF64,
     * architecture mismatches, `DT_RUNPATH`/`DT_RPATH`/audit tags) and verifies `PT_INTERP`
     * and `DT_NEEDED` against [BASELINE_NATIVE_IMAGE_DEPENDENCIES] + [extraAllowedDependencies].
     */
    @JvmStatic
    public fun verifyBinaryElf(
        elfFile: Path,
        extraAllowedDependencies: Set<String> = emptySet(),
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
    ): ElfDynamicDependencies {
        val elf = ElfDynamicDependencyParser.parse(elfFile, expectedMachine = expectedMachine)
        verifyElfRuntimeSurface(elfFile, elf, BASELINE_NATIVE_IMAGE_DEPENDENCIES + extraAllowedDependencies)
        return elf
    }

    /** Verifies already-parsed [elf] interpreter and `DT_NEEDED` closure against [allowedDependencies]. */
    @JvmStatic
    public fun verifyElfRuntimeSurface(
        elfFile: Path,
        elf: ElfDynamicDependencies,
        allowedDependencies: Set<String> = BASELINE_NATIVE_IMAGE_DEPENDENCIES,
    ) {
        val interpreter = elf.interpreter
        if (interpreter != null) {
            require(interpreter in ALLOWED_STANDARD_INTERPRETERS) {
                "Native image binary $elfFile declares disallowed PT_INTERP interpreter: $interpreter"
            }
        }
        ElfDynamicDependencyParser.verifyAllowedDependencies(elfFile, elf, allowedDependencies)
    }
}
