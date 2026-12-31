package dev.mazewall.enforcer.api

import com.tngtech.archunit.base.DescribedPredicate
import com.tngtech.archunit.core.domain.JavaClass
import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaMethodCall
import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.CacheMode
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import java.lang.foreign.Arena
import java.util.concurrent.Executors

@AnalyzeClasses(
    locations = [AllProductionModuleLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, RepositoryCompiledTestOutputs::class],
    cacheMode = CacheMode.FOREVER,
)
class CrossModuleSecurityArchitectureTest {
    @ArchTest
    fun arenaOfAutoIsBannedAcrossAllModules(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall..")
            .should()
            .callMethodWhere(
                object : DescribedPredicate<JavaMethodCall>("calls to Arena.ofAuto") {
                    override fun test(input: JavaMethodCall): Boolean =
                        input.target.owner.isAssignableTo(Arena::class.java) &&
                            input.target.name == "ofAuto"
                },
            ).because("GC-managed auto arenas can be cleaned up while kernel structures still reference them.")
            .check(allClasses)
    }

    @ArchTest
    fun virtualThreadsAreBannedInContainmentModules(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAnyPackage(
                "dev.mazewall.platform..",
                "dev.mazewall.ffi..",
                "dev.mazewall.enforcer..",
                "dev.mazewall.landlock..",
                "dev.mazewall.seccomp..",
                "dev.mazewall.profiler..",
                "dev.mazewall.kernelhound..",
                "dev.mazewall.portal.worker..",
                "dev.mazewall.sbob.runtime..",
                "dev.mazewall.sbob.agent..",
                "dev.mazewall.sbob.spring..",
            ).should()
            .callMethodWhere(
                object : DescribedPredicate<JavaMethodCall>("calls to virtual thread creation APIs") {
                    override fun test(input: JavaMethodCall): Boolean {
                        val owner = input.target.owner
                        val name = input.target.name
                        return (owner.isAssignableTo(Executors::class.java) && name == "newVirtualThreadPerTaskExecutor") ||
                            (owner.isAssignableTo(Thread::class.java) && (name == "ofVirtual" || name == "startVirtualThread"))
                    }
                },
            ).because("Virtual threads pin/contaminate carrier threads inside containment modules.")
            .check(allClasses)
    }

    @ArchTest
    fun classesHoldingOsOrNativeResourceFieldsMustImplementAutoCloseable(allClasses: JavaClasses) {
        val highRiskResourceTypes =
            setOf(
                "java.lang.foreign.Arena",
                "dev.mazewall.ffi.memory.NativeArena",
                "dev.mazewall.platform.engine.NativeMapping",
                "dev.mazewall.platform.socket.PrivateUnixEndpoint",
                "java.nio.channels.Selector",
                "java.nio.channels.SocketChannel",
                "java.nio.channels.ServerSocketChannel",
                "java.nio.channels.FileChannel",
                "java.nio.channels.DatagramChannel",
                "java.net.Socket",
                "java.net.ServerSocket",
                "java.net.DatagramSocket",
                "java.net.URLClassLoader",
                "java.util.zip.ZipFile",
                "java.util.jar.JarFile",
                "java.nio.file.FileSystem",
                "jdk.jfr.Recording",
            )
        val borrowedViewAllowlist =
            setOf(
                // Intentionally non-closeable wrapper over Arena.global().
                "dev.mazewall.ffi.memory.GlobalNativeAllocator",
                // Holds process-lifetime Arena.global() symbol lookup.
                "dev.mazewall.ffi.internal.RealNativeStackContexts\$Binding",
                // Private borrowed line reader over SocketChannel/Selector owned by PortalAuditSession.
                "dev.mazewall.portal.internal.PortalAuditSession\$AuditInput",
                // Shared lifecycle token holding an optional borrowed NativeArena reference closed via FileDescriptor.close().
                "dev.mazewall.platform.fd.FdLifecycle",
                // Private scratch-buffer holder borrowing the caller's scoped NativeArena.
                "dev.mazewall.kernelhound.internal.scoped.TcpConservationSensor\$SnapshotBuffers",
                // Internal carrier data class whose endpoint/cgroup/audit are retired by StartupRetirement and SlotDestroyer.
                "dev.mazewall.portal.internal.DirectWorkerResources",
                // Internal startup-attempt holder whose endpoint is retired by StartupRetirement.
                "dev.mazewall.portal.internal.StartupAttempt",
                // Scoped callback view over the FileChannel owned and closed by DiskZipHygieneStreamer.streamVerifiedEntries.
                "dev.mazewall.sbob.core.internal.DiskZipHygieneStreamer\$VerifiedZipEntry",
            )
        val violations = mutableListOf<String>()
        for (javaClass in allClasses) {
            if (!javaClass.packageName.startsWith("dev.mazewall.")) continue
            if (javaClass.packageName.startsWith("dev.mazewall.profiler.tiere")) continue
            if (javaClass.packageName.startsWith("dev.mazewall.detekt")) continue
            if (javaClass.isInterface || javaClass.isEnum || javaClass.isAnonymousClass || (javaClass.isMemberClass && javaClass.simpleName == "Companion")) continue
            if (javaClass.name in borrowedViewAllowlist) continue
            if (javaClass.isAssignableTo(AutoCloseable::class.java) || javaClass.isAssignableTo("dev.mazewall.platform.fd.Retireable")) continue
            for (field in javaClass.fields) {
                if (field.modifiers.contains(JavaModifier.STATIC)) continue
                val fieldType: JavaClass = field.rawType
                if (fieldType.name in highRiskResourceTypes || highRiskResourceTypes.any { fieldType.isAssignableTo(it) }) {
                    violations += "${javaClass.name}.${field.name}: ${fieldType.name}"
                }
            }
        }
        check(violations.isEmpty()) {
            "Production classes holding high-risk OS/native resource fields must implement AutoCloseable or Retireable " +
                "(or be explicitly justified in borrowedViewAllowlist):\n  " +
                violations.sorted().joinToString("\n  ")
        }
    }
}
