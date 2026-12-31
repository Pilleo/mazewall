package dev.mazewall.sbob.graalvm

import dev.mazewall.sbob.graalvm.internal.ForeignDowncallRegistrar
import org.graalvm.nativeimage.hosted.Feature

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * GraalVM `native-image` hosted feature registering all Mazewall `:platform` Linux FFM
 * downcall descriptors during `Feature.duringSetup`.
 */
public class MazewallForeignAccessFeature : Feature {
    /** Registers all deduplicated `:platform` FFM downcalls with GraalVM `RuntimeForeignAccess`. */
    public override fun duringSetup(access: Feature.DuringSetupAccess) {
        val _ = ForeignDowncallRegistrar.registerAll()
    }
}
