package dev.mazewall

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.classfile.MethodModel
import java.lang.classfile.instruction.InvokeInstruction
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.isRegularFile

/**
 * Exhaustive bytecode witness (using JDK 25 `java.lang.classfile`) ensuring every production
 * `public static void main(String[])` across all discovered production modules is explicitly
 * classified and every sidecar daemon/helper invokes its self-confinement routine.
 */
internal class SidecarConfinementWitnessTest {
    private sealed interface EntrypointClassification {
        data class SelfConfinedSidecar(
            val witnessOwnerClass: String,
            val requiredCallOwners: Set<String>,
            val requiredCallMethods: Set<String>,
        ) : EntrypointClassification

        data class NonSidecarEntrypoint(
            val reason: String,
        ) : EntrypointClassification
    }

    private companion object {
        private val TOP_LEVEL_INCLUDE_PATTERN = Regex("""^include\("(:[^"]+)"\)""")
        private val EXCLUDED_PREFIXES =
            listOf(
                "tests/",
                "test-support/",
                "demos/",
                "integrations/",
            )
        private val EXCLUDED_EXACT = setOf("detekt-rules")

        fun discoverProductionModules(settingsFile: Path): List<String> {
            check(Files.isRegularFile(settingsFile)) { "Missing settings.gradle.kts: $settingsFile" }
            return Files
                .readAllLines(settingsFile)
                .mapNotNull { line -> TOP_LEVEL_INCLUDE_PATTERN.find(line.trim())?.groupValues?.get(1) }
                .distinct()
                .map { modulePath -> modulePath.removePrefix(":").replace(':', '/') }
                .filterNot { dirRel ->
                    dirRel in EXCLUDED_EXACT || EXCLUDED_PREFIXES.any(dirRel::startsWith)
                }
        }

        const val MAIN_DESCRIPTOR = "([Ljava/lang/String;)V"

        val REGISTRY: Map<String, EntrypointClassification> =
            mapOf(
                "dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain" to
                    EntrypointClassification.NonSidecarEntrypoint(
                        "Operator manifest-probe driver invoked once under libmazewall_manifest_probe.so to emit MAZEWALL-MANIFEST 2",
                    ),
                "dev.mazewall.enforcer.subprocess.SealedSpawnerMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.enforcer.subprocess.SealedSpawnerMain",
                        requiredCallOwners = setOf("dev/mazewall/seccomp/PureJavaBpfEngine"),
                        requiredCallMethods = setOf("installFilter"),
                    ),
                "dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon",
                        requiredCallOwners = setOf("dev/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "dev.mazewall.enforcer.internal.supervisor.SocketHelperMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.enforcer.internal.supervisor.ConfinedHelperConfinement",
                        requiredCallOwners = setOf("dev/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "dev.mazewall.profiler.internal.engine.ProfilerDaemon" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.profiler.internal.engine.RealDaemonRunner",
                        requiredCallOwners = setOf("dev/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "dev.mazewall.profiler.internal.engine.ProfilerPreparationMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.profiler.internal.engine.ProfilerPreparationMain",
                        requiredCallOwners = setOf("dev/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMain",
                        requiredCallOwners = setOf("dev/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "dev.mazewall.portal.worker.PortalWorkerMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.portal.worker.PortalWorkerMain",
                        requiredCallOwners = setOf("dev/mazewall/enforcer/api/PortalWorkerContainment"),
                        requiredCallMethods = setOf("installOnPreExecLandlockedDedicatedProcess"),
                    ),
                "dev.mazewall.portal.worker.PortalNativeWorkerMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "dev.mazewall.portal.worker.PortalNativeWorkerMain",
                        requiredCallOwners = setOf("dev/mazewall/enforcer/api/PortalWorkerContainment"),
                        requiredCallMethods = setOf("installOnPreExecLandlockedDedicatedProcess"),
                    ),
                "dev.mazewall.portal.internal.PortalIsolatedLauncherMain" to
                    EntrypointClassification.NonSidecarEntrypoint("Root operator launcher service that spawns confined workers"),
                "dev.mazewall.portal.worker.PortalSealedSpawnerMain" to
                    EntrypointClassification.NonSidecarEntrypoint(
                        "Unprivileged -Xint portal worker spawner locked with PR_SET_DUMPABLE=0, PR_SET_NO_NEW_PRIVS=1, pinned host pidfd, and PreExecLandlockLauncher",
                    ),
                "dev.mazewall.profiler.api.LiveCorridorCli" to
                    EntrypointClassification.NonSidecarEntrypoint(
                        "Operator CLI tool for live-corridor artifact locking, plan export, and sealing",
                    ),
                "dev.mazewall.sbob.core.internal.JdkSinkCatalogGeneratorMain" to
                    EntrypointClassification.NonSidecarEntrypoint("Build-time offline JDK sink catalog generator"),
                "dev.mazewall.sbob.cli.SbobCli" to
                    EntrypointClassification.NonSidecarEntrypoint("Developer CLI tool"),
            )
    }

    @Test
    fun `production module discovery reads settings gradle and includes portals processor`() {
        val repoRoot = Path.of("").toAbsolutePath().normalize()
        val discovered = discoverProductionModules(repoRoot.resolve("settings.gradle.kts"))
        assertTrue("portals/processor" in discovered, "Expected portals/processor in discovered production modules: $discovered")
        assertTrue("platform" in discovered)
        assertTrue("enforcer" in discovered)
        assertTrue(discovered.none { it == "detekt-rules" || it.startsWith("demos/") || it.startsWith("test-support/") || it.startsWith("tests/") || it.startsWith("integrations/") })
    }

    @Test
    fun `production module discovery picks up newly included module`(
        @TempDir tempDir: Path,
    ) {
        val settings = tempDir.resolve("settings.gradle.kts")
        Files.writeString(
            settings,
            """
            include(":platform")
            include(":new:service")
            include(":detekt-rules")
            include(":demos:sample")
            include(":test-support:helpers")
            include(":tests:repository")
            include(":integrations:spring:starter")
            """.trimIndent() + "\n",
        )
        assertEquals(listOf("platform", "new/service"), discoverProductionModules(settings))
    }

    @Test
    fun `every production main entrypoint is registered and every sidecar invokes self-confinement`() {
        val repoRoot = Path.of("").toAbsolutePath().normalize()
        val productionModules = discoverProductionModules(repoRoot.resolve("settings.gradle.kts"))
        val classFile = ClassFile.of()
        val discoveredMains = sortedSetOf<String>()
        val classesByName = mutableMapOf<String, List<Path>>()

        for (module in productionModules) {
            for (lang in listOf("kotlin", "java")) {
                val classesDir = repoRoot.resolve("$module/build/classes/$lang/main")
                if (!Files.isDirectory(classesDir)) continue
                Files.walk(classesDir).use { stream ->
                    stream
                        .filter { it.isRegularFile() && it.extension == "class" }
                        .forEach { file ->
                            val model = classFile.parse(file)
                            val fqn = model.thisClass().asInternalName().replace('/', '.')
                            val topLevel = fqn.substringBefore('$')
                            classesByName.getOrPut(topLevel) { mutableListOf() }.let { (it as MutableList<Path>).add(file) }
                            if (model.methods().any(::isPublicStaticMain)) {
                                discoveredMains.add(fqn)
                            }
                        }
                }
            }
        }

        assertEquals(
            REGISTRY.keys.toSortedSet(),
            discoveredMains,
            "Production main(String[]) entrypoints drifted from SidecarConfinementWitnessTest.REGISTRY",
        )

        for ((entrypoint, classification) in REGISTRY) {
            if (classification !is EntrypointClassification.SelfConfinedSidecar) continue
            val candidateFiles = classesByName[classification.witnessOwnerClass.substringBefore('$')].orEmpty()
            assertTrue(
                candidateFiles.isNotEmpty(),
                "Missing compiled class files for sidecar witness ${classification.witnessOwnerClass} (entrypoint=$entrypoint)",
            )
            val witnessInternalPrefix = classification.witnessOwnerClass.replace('.', '/')
            val matchedCall =
                candidateFiles.any { file ->
                    val model = classFile.parse(file)
                    val name = model.thisClass().asInternalName()
                    if (name != witnessInternalPrefix && !name.startsWith("$witnessInternalPrefix$")) {
                        false
                    } else {
                        model.methods().any { method ->
                            method
                                .code()
                                .map { code ->
                                code.any { element ->
                                    element is InvokeInstruction &&
                                        element.owner().asInternalName() in classification.requiredCallOwners &&
                                        element.name().stringValue().let { invoked ->
                                            classification.requiredCallMethods.any { required ->
                                                invoked == required || invoked.startsWith("$required$")
                                            }
                                        }
                                }
                            }.orElse(false)
                        }
                    }
                }
            assertTrue(
                matchedCall,
                "Sidecar $entrypoint (${classification.witnessOwnerClass}) does not invoke " +
                    "${classification.requiredCallOwners}#${classification.requiredCallMethods}",
            )
        }
    }

    private fun isPublicStaticMain(method: MethodModel): Boolean =
        method.methodName().stringValue() == "main" &&
            method.methodType().stringValue() == MAIN_DESCRIPTOR &&
            (method.flags().flagsMask() and (ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)) ==
            (ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
}
