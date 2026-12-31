package preview

import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ScopedProfiler

fun main() {
    if (ScopedProfiler.isSupported()) {
        ScopedProfiler.capture("preview-clean") {}.assertNoTcp()
    }
    val spec =
        IoBoundarySpec
            .builder()
            .scopeName("preview-io")
            .forbidExternalNetwork(true)
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    KernelHound.assertIoBoundary(spec) {}
    println("KernelHound quickstart verified (scopedSupported=${ScopedProfiler.isSupported()})")
}
