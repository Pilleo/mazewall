package io.mazewall.sbob.spring

import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.runtime.StageK0Request
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.ConfigurableApplicationContext
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Early Stage K0 bootstrap hook for GraalVM Native Image binaries (`RuntimeKind.GRAALVM_NATIVE`),
 * where HotSpot `-javaagent` does not execute, verifying embedded `.note.sbob` or detached
 * `.sbob-seal` metadata and engaging `SbobKernelLockdown` prior to Spring context startup.
 */
public object SbobNativeBootstrap {
    /**
     * Loads and verifies the native executable at [binaryPath] (default `/proc/self/exe`) against
     * its embedded `.note.sbob` section or [detachedSealPath] / `<realPath>.sbob-seal` sidecar,
     * engages Stage K0 lockdown, and returns a populated [SbobRuntimeContext].
     */
    @JvmOverloads
    public fun engageFromSelfExecutable(
        binaryPath: Path = Path.of("/proc/self/exe"),
        detachedSealPath: Path? = null,
        flagInput: StartupFlagCheckInput = StartupFlagCheckInput(emptyList()),
        writableOverridePaths: Set<Path> = emptySet(),
        haltOnFailure: Boolean = true,
        backend: KernelEnforcementBackend = SbobKernelLockdown.defaultBackend(),
    ): SbobRuntimeContext =
        try {
            val bundle = SealVerifier.loadVerifiedNativeBinary(binaryPath, detachedSealPath)
            val receipt =
                SbobKernelLockdown.engageStageK0(
                    StageK0Request(
                        profile = bundle.jvmProfile,
                        flagInput = flagInput,
                        writableOverridePaths = writableOverridePaths,
                    ),
                    backend,
                )
            SbobRuntimeContext(
                profile = bundle.jvmProfile,
                bundle = bundle,
                writableOverridePaths = writableOverridePaths,
                haltOnFailure = haltOnFailure,
                backend = backend,
                stageK0Receipt = receipt,
            )
        } catch (ex: SbobFailureException) {
            handleFailure(ex, haltOnFailure)
        }

    /** Parses `sbob-jvm.yaml`, engages Stage K0 lockdown, and returns a [SbobRuntimeContext]. */
    public fun engageNativeStageK0(
        profileYaml: String,
        flagInput: StartupFlagCheckInput,
        writableOverridePaths: Set<Path> = emptySet(),
        haltOnFailure: Boolean = false,
        backend: KernelEnforcementBackend = SbobKernelLockdown.defaultBackend(),
    ): SbobRuntimeContext =
        try {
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
            SbobRuntimeContext(
                profile = profile,
                bundle = null,
                writableOverridePaths = writableOverridePaths,
                haltOnFailure = haltOnFailure,
                backend = backend,
                stageK0Receipt = receipt,
            )
        } catch (ex: SbobFailureException) {
            handleFailure(ex, haltOnFailure)
        }

    private fun handleFailure(
        ex: SbobFailureException,
        haltOnFailure: Boolean,
    ): Nothing {
        System.err.println("[${ex.exitCode.name} (${ex.exitCode.code})] ${ex.message.orEmpty()}")
        if (haltOnFailure) {
            Runtime.getRuntime().halt(ex.exitCode.code)
        }
        throw ex
    }
}

/**
 * Spring [ApplicationContextInitializer] engaging [SbobNativeBootstrap.engageFromSelfExecutable]
 * before bean refresh and registering the resulting [SbobRuntimeContext] bean into the context.
 */
public class SbobNativeApplicationContextInitializer(
    private val contextSupplier: () -> SbobRuntimeContext,
) : ApplicationContextInitializer<ConfigurableApplicationContext> {
    /** Configures self-executable verification against [binaryPath] and [detachedSealPath]. */
    @JvmOverloads
    public constructor(
        binaryPath: Path = Path.of("/proc/self/exe"),
        detachedSealPath: Path? = null,
        flagInput: StartupFlagCheckInput = StartupFlagCheckInput(emptyList()),
        writableOverridePaths: Set<Path> = emptySet(),
        haltOnFailure: Boolean = true,
        backend: KernelEnforcementBackend = SbobKernelLockdown.defaultBackend(),
    ) : this(
        {
            SbobNativeBootstrap.engageFromSelfExecutable(
                binaryPath = binaryPath,
                detachedSealPath = detachedSealPath,
                flagInput = flagInput,
                writableOverridePaths = writableOverridePaths,
                haltOnFailure = haltOnFailure,
                backend = backend,
            )
        },
    )

    override fun initialize(applicationContext: ConfigurableApplicationContext) {
        if (applicationContext.parent != null) {
            return
        }
        val runtimeContext = contextSupplier()
        val beanFactory = applicationContext.beanFactory
        if (!beanFactory.containsBeanDefinition(BEAN_NAME) &&
            beanFactory.getBeanNamesForType(SbobRuntimeContext::class.java, false, false).isEmpty()
        ) {
            beanFactory.registerSingleton(BEAN_NAME, runtimeContext)
        }
    }

    private companion object {
        const val BEAN_NAME = "sbobRuntimeContext"
    }
}
