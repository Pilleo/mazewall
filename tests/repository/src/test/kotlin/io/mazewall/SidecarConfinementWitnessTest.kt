package io.mazewall

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import java.lang.classfile.MethodModel
import java.lang.classfile.instruction.InvokeInstruction
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.isRegularFile

/**
 * Exhaustive bytecode witness (using JDK 25 `java.lang.classfile`) ensuring every production
 * `public static void main(String[])` across all 15 modules is explicitly classified and every
 * sidecar daemon/helper invokes its self-confinement routine.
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
        val PRODUCTION_MODULES =
            listOf(
                "platform",
                "enforcer",
                "profiler",
                "portals/runtime",
                "portals/codegen",
                "portals/worker",
                "sbob/annotations",
                "sbob/schema",
                "sbob/core",
                "sbob/graalvm-feature",
                "sbob/cli",
                "sbob/gradle-plugin",
                "sbob/runtime",
                "sbob/agent",
                "sbob/spring-boot",
                "sbob/adapters",
                "sbob/micronaut",
            )

        const val MAIN_DESCRIPTOR = "([Ljava/lang/String;)V"

        val REGISTRY: Map<String, EntrypointClassification> =
            mapOf(
                "io.mazewall.enforcer.subprocess.SealedSpawnerMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "io.mazewall.enforcer.subprocess.SealedSpawnerMain",
                        requiredCallOwners = setOf("io/mazewall/seccomp/PureJavaBpfEngine"),
                        requiredCallMethods = setOf("installFilter"),
                    ),
                "io.mazewall.enforcer.internal.supervisor.SupervisorDaemon" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "io.mazewall.enforcer.internal.supervisor.SupervisorDaemon",
                        requiredCallOwners = setOf("io/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "io.mazewall.enforcer.internal.supervisor.SocketHelperMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "io.mazewall.enforcer.internal.supervisor.ConfinedHelperConfinement",
                        requiredCallOwners = setOf("io/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "io.mazewall.profiler.internal.engine.ProfilerDaemon" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "io.mazewall.profiler.internal.engine.RealDaemonRunner",
                        requiredCallOwners = setOf("io/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "io.mazewall.profiler.internal.engine.ProfilerPreparationMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "io.mazewall.profiler.internal.engine.ProfilerPreparationMain",
                        requiredCallOwners = setOf("io/mazewall/seccomp/DaemonSecurityAttestation"),
                        requiredCallMethods = setOf("lockAndInstall"),
                    ),
                "io.mazewall.portal.worker.PortalWorkerMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "io.mazewall.portal.worker.PortalWorkerMain",
                        requiredCallOwners = setOf("io/mazewall/enforcer/api/PortalWorkerContainment"),
                        requiredCallMethods = setOf("installOnPreExecLandlockedDedicatedProcess"),
                    ),
                "io.mazewall.portal.worker.PortalNativeWorkerMain" to
                    EntrypointClassification.SelfConfinedSidecar(
                        witnessOwnerClass = "io.mazewall.portal.worker.PortalNativeWorkerMain",
                        requiredCallOwners = setOf("io/mazewall/enforcer/api/PortalWorkerContainment"),
                        requiredCallMethods = setOf("installOnPreExecLandlockedDedicatedProcess"),
                    ),
                "io.mazewall.profiler.strace.StraceWorkloadRunner" to
                    EntrypointClassification.NonSidecarEntrypoint("Developer strace workload harness"),
                "io.mazewall.portal.internal.PortalIsolatedLauncherMain" to
                    EntrypointClassification.NonSidecarEntrypoint("Root operator launcher service that spawns confined workers"),
                "io.mazewall.portal.worker.PortalSealedSpawnerMain" to
                    EntrypointClassification.NonSidecarEntrypoint(
                        "Unprivileged -Xint portal worker spawner locked with PR_SET_DUMPABLE=0, PR_SET_NO_NEW_PRIVS=1, pinned host pidfd, and PreExecLandlockLauncher",
                    ),
                "io.mazewall.sbob.core.internal.JdkSinkCatalogGeneratorMain" to
                    EntrypointClassification.NonSidecarEntrypoint("Build-time offline JDK sink catalog generator"),
                "io.mazewall.sbob.cli.SbobCli" to
                    EntrypointClassification.NonSidecarEntrypoint("Developer CLI tool"),
            )
    }

    @Test
    fun `every production main entrypoint is registered and every sidecar invokes self-confinement`() {
        val repoRoot = Path.of("").toAbsolutePath().normalize()
        val classFile = ClassFile.of()
        val discoveredMains = sortedSetOf<String>()
        val classesByName = mutableMapOf<String, List<Path>>()

        for (module in PRODUCTION_MODULES) {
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
