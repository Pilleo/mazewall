package dev.mazewall.sbob.spring

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.runtime.SbobKernelLockdown
import dev.mazewall.sbob.runtime.StageK0Request
import dev.mazewall.sbob.runtime.StartupFlagCheckInput
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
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
        } catch (
            // SUPPRESSION-RATIONALE: [host-boundary] Fail-closed Stage K0 bootstrap must halt JVM on unexpected Throwables when haltOnFailure is true and propagate Errors when false.
            @Suppress("TooGenericExceptionCaught") ex: Throwable,
        ) {
            handleUnexpectedFailure(ex, haltOnFailure)
        }

    /**
     * Parses raw `sbob-jvm.yaml`, engages Stage K0 lockdown, and returns a [SbobRuntimeContext].
     *
     * **Security note:** This entrypoint does **not** verify an embedded `.note.sbob` section or
     * detached `.sbob-seal` sidecar (`bundle` is `null`). Prefer [engageFromSelfExecutable] for
     * production native binaries.
     */
    public fun engageNativeStageK0(
        profileYaml: String,
        flagInput: StartupFlagCheckInput,
        writableOverridePaths: Set<Path> = emptySet(),
        haltOnFailure: Boolean = true,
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
        } catch (
            // SUPPRESSION-RATIONALE: [host-boundary] Fail-closed Stage K0 bootstrap must halt JVM on unexpected Throwables when haltOnFailure is true and propagate Errors when false.
            @Suppress("TooGenericExceptionCaught") ex: Throwable,
        ) {
            handleUnexpectedFailure(ex, haltOnFailure)
        }

    private fun handleUnexpectedFailure(
        ex: Throwable,
        haltOnFailure: Boolean,
    ): Nothing {
        if (!haltOnFailure && ex is Error) {
            throw ex
        }
        handleFailure(
            SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Unexpected Stage K0 native bootstrap failure: ${ex.message ?: ex.javaClass.simpleName}",
                cause = ex,
            ),
            haltOnFailure,
        )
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
            !beanFactory.containsSingleton(BEAN_NAME) &&
            beanFactory.getBeanNamesForType(SbobRuntimeContext::class.java, false, false).isEmpty()
        ) {
            beanFactory.registerSingleton(BEAN_NAME, runtimeContext)
        }
    }

    private companion object {
        const val BEAN_NAME = "sbobRuntimeContext"
    }
}
