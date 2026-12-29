package io.mazewall.portal.internal

import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.portal.spi.PortalGenerationMeasurement
import io.mazewall.portal.spi.PortalMeasurementBudget
import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.spi.PortalWorkerLaunch
import io.mazewall.portal.spi.RawPortalLaunchSpec
import io.mazewall.portal.spi.RawPortalProtocol
import io.mazewall.portal.spi.RuntimePortalLaunchSpec
import io.mazewall.portal.spi.RuntimePortalProtocol
import io.mazewall.portal.spi.WorkerBundleMaterializer
import java.io.File
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.nio.file.Files
import java.nio.file.LinkOption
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
    const val WORKER_MODULE: String = "io.mazewall.portal.worker"
    const val WORKER_MAIN_CLASS: String = "io.mazewall.portal.worker.PortalWorkerMain"

    val NATIVE_ACCESS_MODULES: List<String> =
        listOf(
            "io.mazewall.platform",
            "io.mazewall.enforcer",
        )

    val REQUIRED_MODULES: Set<String> =
        setOf(
            "io.mazewall.platform",
            "io.mazewall.enforcer",
            "io.mazewall.portal.runtime",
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
            val moduleName = readExplicitModuleName(entry)
            if (moduleName != null && moduleName in REQUIRED_MODULES) {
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

    fun measureGeneration(
        classpath: String,
        moduleSplit: WorkerClasspathSplit?,
        guestClasspath: List<Path>,
        rawLaunch: RawPortalLaunchSpec?,
        workerLaunch: PortalWorkerLaunch?,
        budget: PortalMeasurementBudget,
        runtimeLaunch: RuntimePortalLaunchSpec? = null,
        nativeAdapterModule: VerifiedAdapterModule? = null,
    ): PortalWorkerGeneration =
        when {
            rawLaunch != null -> {
                val baseModules = moduleSplit?.modulePath.orEmpty()
                val attestedRuntime =
                    if (moduleSplit != null) {
                        (baseModules + listOfNotNull(nativeAdapterModule?.jarPath)).joinToString(File.pathSeparator)
                    } else {
                        classpath
                    }
                PortalWorkerGeneration.captureRaw(attestedRuntime, rawLaunch.handlerClassName, rawLaunch.handlerClasspath, budget)
            }
            runtimeLaunch != null -> {
                val baseModules = moduleSplit?.modulePath.orEmpty()
                val attestedRuntime =
                    if (moduleSplit != null) {
                        (baseModules + listOfNotNull(nativeAdapterModule?.jarPath)).joinToString(File.pathSeparator)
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
                val attestedClasspath = (moduleSplit.modulePath + listOfNotNull(nativeAdapterModule?.jarPath) + guestClasspath).joinToString(File.pathSeparator)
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
        nativeAdapterModule: VerifiedAdapterModule? = null,
        grantNativeAccess: Boolean = true,
    ): JvmChildSpec {
        val effectiveModulePath =
            if (moduleSplit != null && nativeAdapterModule != null) {
                moduleSplit.modulePath + listOf(nativeAdapterModule.jarPath)
            } else {
                moduleSplit?.modulePath.orEmpty()
            }
        val effectiveNativeAccess =
            if (grantNativeAccess && moduleSplit != null) {
                if (nativeAdapterModule != null) {
                    require(nativeAdapterModule.moduleName != "ALL-UNNAMED") {
                        "native adapter module name must never be ALL-UNNAMED"
                    }
                    NATIVE_ACCESS_MODULES + nativeAdapterModule.moduleName
                } else {
                    NATIVE_ACCESS_MODULES
                }
            } else {
                emptyList()
            }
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
        )
    }

    private fun readExplicitModuleName(entry: Path): String? {
        val isJar =
            Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS) &&
                entry.fileName.toString().endsWith(".jar", ignoreCase = true)
        if (!isJar) return null
        return try {
            val descriptor =
                ModuleFinder
                    .of(entry)
                    .findAll()
                    .singleOrNull()
                    ?.descriptor()
            descriptor?.takeUnless { it.isAutomatic }?.name()
        } catch (_: FindException) {
            null
        }
    }
}
