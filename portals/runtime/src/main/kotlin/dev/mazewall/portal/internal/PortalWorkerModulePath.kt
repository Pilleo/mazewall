package dev.mazewall.portal.internal

import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.spi.PortalClasspathSnapshots
import dev.mazewall.portal.spi.PortalGenerationMeasurement
import dev.mazewall.portal.spi.PortalMeasurementBudget
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.RawPortalLaunchSpec
import dev.mazewall.portal.spi.RawPortalProtocol
import dev.mazewall.portal.spi.RuntimePortalLaunchSpec
import dev.mazewall.portal.spi.RuntimePortalProtocol
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import java.io.File
import java.nio.file.Path

internal data class WorkerClasspathSplit(
    val modulePath: List<Path>,
    val guestClasspath: List<Path>,
)

/**
 * Separates the 5 trusted named Mazewall runtime modules (`--module-path`) from all other
 * JARs/entries (`--guest-classpath`), preserving original entry order in each partition.
 */
internal object PortalWorkerModulePath {
    const val WORKER_MODULE: String = "dev.mazewall.portal.worker"
    const val WORKER_MAIN_CLASS: String = "dev.mazewall.portal.worker.PortalWorkerMain"

    val NATIVE_ACCESS_MODULES: List<String> =
        listOf(
            "dev.mazewall.platform",
            "dev.mazewall.enforcer",
        )

    val REQUIRED_MODULES: Set<String> =
        setOf(
            "dev.mazewall.platform",
            "dev.mazewall.enforcer",
            "dev.mazewall.portal.runtime",
            WORKER_MODULE,
            "kotlin.stdlib",
        )

    /**
     * Returns `null` when [entries] do not contain all 5 trusted named modules.
     * Throws [IllegalArgumentException] if a trusted module name appears more than once.
     */
    fun partitionOrNull(entries: List<Path>): WorkerClasspathSplit? {
        val seenTrusted = LinkedHashMap<String, Path>()
        val moduleEntries = ArrayList<Path>()
        val guestEntries = ArrayList<Path>()
        for (entry in entries) {
            val moduleName = PortalClasspathSnapshots.readTrustedModuleName(entry)
            if (moduleName != null) {
                require(seenTrusted.put(moduleName, entry) == null) {
                    "duplicate trusted Mazewall runtime module '$moduleName': $entry"
                }
                moduleEntries.add(entry)
            } else {
                guestEntries.add(entry)
            }
        }
        return if (seenTrusted.keys == REQUIRED_MODULES) {
            WorkerClasspathSplit(moduleEntries, guestEntries)
        } else {
            null
        }
    }

    fun requireModuleSplit(classpath: String): WorkerClasspathSplit {
        val entries = classpath.split(File.pathSeparatorChar).filter(String::isNotBlank).map(Path::of)
        return requireNotNull(partitionOrNull(entries)) {
            "pre-exec portal worker launch requires a valid JPMS module path containing: " +
                REQUIRED_MODULES.joinToString()
        }
    }

    fun guestClasspathArgs(guestClasspath: List<Path>): List<String> =
        if (guestClasspath.isNotEmpty()) {
            listOf(PortalWorkerArgs.GUEST_CLASSPATH, guestClasspath.joinToString(File.pathSeparator) { it.toString() })
        } else {
            emptyList()
        }

    fun launchModeArgs(
        rawLaunch: RawPortalLaunchSpec?,
        runtimeLaunch: RuntimePortalLaunchSpec?,
    ): List<String> =
        when {
            rawLaunch != null ->
                listOf(
                    RawPortalProtocol.RAW_HANDLER_ARG,
                    rawLaunch.handlerClassName,
                    RawPortalProtocol.RAW_CLASSPATH_ARG,
                    rawLaunch.handlerClasspath.joinToString(File.pathSeparator) { it.toString() },
                )
            runtimeLaunch != null ->
                buildList {
                    add(RuntimePortalProtocol.RUNTIME_CONTRACT_ARG)
                    add(runtimeLaunch.contractClassName)
                    add(RuntimePortalProtocol.RUNTIME_IMPL_ARG)
                    add(runtimeLaunch.implementationClassName)
                    add(RuntimePortalProtocol.RUNTIME_SCHEMA_FINGERPRINT_ARG)
                    add(runtimeLaunch.schemaFingerprint)
                    for (adapterClass in runtimeLaunch.typeAdapterClassNames) {
                        add(RuntimePortalProtocol.RUNTIME_TYPE_ADAPTER_ARG)
                        add(adapterClass)
                    }
                }
            else -> emptyList()
        }

    fun validateAdditionalJdkModules(modules: Set<String>): List<String> {
        if (modules.isEmpty()) return emptyList()
        val sorted = modules.sorted()
        for (moduleName in sorted) {
            require(moduleName in PortalIsolateConfig.ALLOWED_ADDITIONAL_JDK_MODULES) {
                "Disallowed or unsupported JDK module in PortalIsolateConfig.additionalJdkModules: '$moduleName' " +
                    "(allowed safe non-network/non-privileged JDK modules: " +
                    "${PortalIsolateConfig.ALLOWED_ADDITIONAL_JDK_MODULES.sorted().joinToString()})"
            }
        }
        return sorted
    }

    fun measureGeneration(
        classpath: String,
        moduleSplit: WorkerClasspathSplit?,
        guestClasspath: List<Path>,
        rawLaunch: RawPortalLaunchSpec?,
        workerLaunch: PortalWorkerLaunch?,
        budget: PortalMeasurementBudget,
        runtimeLaunch: RuntimePortalLaunchSpec? = null,
        nativeAdapterModules: List<VerifiedAdapterModule> = emptyList(),
    ): PortalWorkerGeneration =
        when {
            rawLaunch != null -> {
                val baseModules = moduleSplit?.modulePath.orEmpty()
                val attestedRuntime =
                    if (moduleSplit != null) {
                        (baseModules + nativeAdapterModules.map { it.jarPath }).joinToString(File.pathSeparator)
                    } else {
                        classpath
                    }
                PortalWorkerGeneration.captureRaw(attestedRuntime, rawLaunch.handlerClassName, rawLaunch.handlerClasspath, budget)
            }
            runtimeLaunch != null -> {
                val baseModules = moduleSplit?.modulePath.orEmpty()
                val attestedRuntime =
                    if (moduleSplit != null) {
                        (baseModules + nativeAdapterModules.map { it.jarPath }).joinToString(File.pathSeparator)
                    } else {
                        classpath
                    }
                PortalWorkerGeneration.captureRuntime(
                    attestedRuntime,
                    runtimeLaunch.contractClassName,
                    runtimeLaunch.implementationClassName,
                    runtimeLaunch.schemaFingerprint,
                    runtimeLaunch.guestClasspath,
                    budget,
                    runtimeLaunch.typeAdapterClassNames,
                )
            }
            moduleSplit != null && (workerLaunch == null || workerLaunch.measurement === PortalGenerationMeasurement.Actual) -> {
                val receipt = workerLaunch?.let { WorkerBundleMaterializer.verifyLaunch(it.artifact, classpath, budget) }
                val attestedClasspath =
                    (moduleSplit.modulePath + nativeAdapterModules.map { it.jarPath } + guestClasspath).joinToString(File.pathSeparator)
                val manifests = workerLaunch?.manifests ?: PortalWorkerGeneration.readManifests(attestedClasspath, budget)
                PortalWorkerGeneration.capture(
                    classpath = attestedClasspath,
                    bundle = workerLaunch?.artifact?.path,
                    manifests = manifests,
                    expectedArtifactDigest = workerLaunch?.artifact?.sha256,
                    budget = budget,
                    verifiedReceipt = receipt,
                )
            }
            else -> (workerLaunch?.measurement ?: PortalGenerationMeasurement.Actual).measure(classpath, workerLaunch, budget)
        }

    fun childSpec(
        mainArgs: List<String>,
        maxHeap: String,
        classpath: String,
        moduleSplit: WorkerClasspathSplit?,
        extraJvmArgs: List<String>,
        nativeAdapterModules: List<VerifiedAdapterModule> = emptyList(),
        additionalJdkModules: Set<String> = emptySet(),
        grantNativeAccess: Boolean = true,
    ): JvmChildSpec {
        val validatedJdkModules = validateAdditionalJdkModules(additionalJdkModules)
        for (adapter in nativeAdapterModules) {
            require(adapter.moduleName != "ALL-UNNAMED") {
                "native adapter module name must never be ALL-UNNAMED"
            }
        }
        val effectiveModulePath =
            if (moduleSplit != null && nativeAdapterModules.isNotEmpty()) {
                moduleSplit.modulePath + nativeAdapterModules.map { it.jarPath }
            } else {
                moduleSplit?.modulePath.orEmpty()
            }
        val effectiveNativeAccess =
            if (grantNativeAccess && moduleSplit != null) {
                NATIVE_ACCESS_MODULES + nativeAdapterModules.map { it.moduleName }
            } else {
                emptyList()
            }
        val effectiveAddModules =
            ((if (moduleSplit != null) nativeAdapterModules.map { it.moduleName } else emptyList()) + validatedJdkModules).distinct()
        return JvmChildSpec(
            mainClass = WORKER_MAIN_CLASS,
            mainArgs = mainArgs,
            maxHeap = maxHeap,
            javaAgents = JavaAgentSelection.None,
            enableNativeAccess = grantNativeAccess,
            classpath = if (moduleSplit == null) classpath else null,
            modulePath = effectiveModulePath,
            nativeAccessModules = effectiveNativeAccess,
            mainModule = if (moduleSplit != null) WORKER_MODULE else null,
            extraJvmArgs = if (grantNativeAccess) extraJvmArgs else extraJvmArgs + listOf("--illegal-native-access=deny"),
            addModules = effectiveAddModules,
        )
    }
}
