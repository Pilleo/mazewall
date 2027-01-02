package preview

import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.ScopedProfiler
import java.nio.file.Files

private const val REQUIRE_KERNELHOUND_PROPERTY = "mazewall.preview.requireKernelHound"

private fun readStrictFlag(): Boolean {
    val raw = System.getProperty(REQUIRE_KERNELHOUND_PROPERTY) ?: return false
    return raw.lowercase().toBooleanStrictOrNull()
        ?: throw IllegalArgumentException("Invalid $REQUIRE_KERNELHOUND_PROPERTY value: '$raw' (expected true or false)")
}

fun main() {
    val strict = readStrictFlag()
    val scopedSupported = ScopedProfiler.isSupported()
    if (strict && !scopedSupported) {
        throw AssertionError("Strict KernelHound quickstart requires ScopedProfiler.isSupported() == true")
    }
    if (scopedSupported) {
        ScopedProfiler.capture("preview-clean") {}.assertNoTcp()
    }
    val unsupportedPolicy =
        if (strict) OnUnsupportedPlatform.FAIL_ALWAYS else OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX
    val spec =
        IoBoundarySpec
            .builder()
            .scopeName("preview-io")
            .forbidExternalNetwork(true)
            .onUnsupportedPlatform(unsupportedPolicy)
            .build()
    KernelHound.assertIoBoundary(spec) {}
    if (strict) {
        val probeFile = Files.createTempFile("kh-quickstart-", ".tmp")
        try {
            val positiveSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("preview-positive-control")
                    .forbidDiskWritesOnly(true)
                    .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                    .build()
            var caught: ProfilerAssertionError? = null
            try {
                KernelHound.assertIoBoundary(positiveSpec) {
                    Files.writeString(probeFile, "probe")
                }
            } catch (e: ProfilerAssertionError) {
                caught = e
            }
            if (caught == null) {
                throw AssertionError(
                    "Strict KernelHound quickstart positive control did not throw ProfilerAssertionError",
                )
            }
        } finally {
            Files.deleteIfExists(probeFile)
        }
    }
    println("KernelHound quickstart verified (strict=$strict, scopedSupported=$scopedSupported)")
}
