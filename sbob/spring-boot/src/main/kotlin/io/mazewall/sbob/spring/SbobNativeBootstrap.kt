package io.mazewall.sbob.spring

import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.PreRatchetGateController
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.runtime.StageK0Request
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Early Stage K0 bootstrap hook for GraalVM Native Image binaries (`RuntimeKind.GRAALVM_NATIVE`),
 * where HotSpot `-javaagent` does not execute, engaging `SbobKernelLockdown` prior to Spring
 * context startup.
 */
public object SbobNativeBootstrap {
    /** Parses `sbob-jvm.yaml`, engages Stage K0 lockdown, and returns a [SbobRuntimeContext]. */
    public fun engageNativeStageK0(
        profileYaml: String,
        flagInput: StartupFlagCheckInput,
        writableOverridePaths: Set<Path> = emptySet(),
        haltOnFailure: Boolean = false,
        backend: KernelEnforcementBackend = SbobKernelLockdown.defaultBackend(),
    ): SbobRuntimeContext {
        val profile = SbobJvmProfile.fromYaml(profileYaml)
        if (profile.runtimeKind != RuntimeKind.GRAALVM_NATIVE) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "SbobNativeBootstrap requires RuntimeKind.GRAALVM_NATIVE, got ${profile.runtimeKind}",
            )
        }
        val receipt =
            SbobKernelLockdown.engageStageK0(
                StageK0Request(
                    profile = profile,
                    flagInput = flagInput,
                    writableOverridePaths = writableOverridePaths,
                ),
                backend,
            )
        return SbobRuntimeContext(
            profile = profile,
            bundle = null,
            gateController = PreRatchetGateController(),
            writableOverridePaths = writableOverridePaths,
            haltOnFailure = haltOnFailure,
            backend = backend,
            stageK0Receipt = receipt,
        )
    }
}
