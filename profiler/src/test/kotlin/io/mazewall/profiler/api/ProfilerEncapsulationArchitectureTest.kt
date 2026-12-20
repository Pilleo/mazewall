package io.mazewall.profiler.api

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.core.importer.Location
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.LocationProvider
import io.mazewall.enforcer.api.Policy
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.networking.NativeDescriptorInputStream
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.profiler.internal.NativeSocketInputStream
import io.mazewall.profiler.internal.ProfilerSocket
import io.mazewall.profiler.internal.engine.ProfilerInstallationContext
import io.mazewall.profiler.internal.engine.ProfilerInstaller
import io.mazewall.profiler.internal.engine.ProfilerSessionHandler
import io.mazewall.profiler.internal.engine.RealProfilerInstaller
import io.mazewall.seccomp.BpfProgram
import java.nio.file.Path
import kotlin.test.assertTrue

class ProfilerWithDependenciesLocations : LocationProvider {
    override fun get(type: Class<*>): Set<Location> =
        setOf(
            ProfilerSessionHandler::class.java,
            SupervisorSocketUtils::class.java,
            SupervisorSeccompNotifInstaller::class.java,
            NativeDescriptorInputStream::class.java,
        ).map { Location.of(it.protectionDomain.codeSource.location) }.toSet()
}

@AnalyzeClasses(
    locations = [ProfilerWithDependenciesLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, ProfilerCompiledTestOutputs::class],
)
class ProfilerEncapsulationArchitectureTest {
    @ArchTest
    fun `ProfilerExecutorWrapper shutdownNow retains public JVM signature`(allClasses: JavaClasses) {
        val wrapper = allClasses.get(Profiler.ProfilerExecutorWrapper::class.java)
        assertTrue(
            wrapper.modifiers.contains(JavaModifier.PUBLIC),
            "ProfilerExecutorWrapper must remain public",
        )
        val method = wrapper.getMethod("shutdownNow")
        assertTrue(
            method.modifiers.contains(JavaModifier.PUBLIC),
            "ProfilerExecutorWrapper.shutdownNow must remain public",
        )
        assertTrue(
            method.rawParameterTypes.isEmpty(),
            "ProfilerExecutorWrapper.shutdownNow must take no parameters",
        )
        assertTrue(
            method.rawReturnType.isEquivalentTo(List::class.java) &&
                method.returnType.name.contains("java.util.List") &&
                method.returnType.name.contains("java.lang.Runnable"),
            "Expected List<Runnable> return type, got ${method.returnType.name}",
        )
    }

    @ArchTest
    fun `incomplete conversion seams are hidden from Java source`(allClasses: JavaClasses) {
        val bill = allClasses.get(BillOfBehavior::class.java)
        val result = allClasses.get(ProfilingResult::class.java)
        assertTrue(
            bill
                .getMethod(
                    "toPolicyAllowingIncomplete",
                    Policy::class.java,
                    Path::class.java,
                    ProfilingCoverage::class.java,
                ).modifiers
                .contains(com.tngtech.archunit.core.domain.JavaModifier.SYNTHETIC),
            "BillOfBehavior.toPolicyAllowingIncomplete must remain synthetic (hidden from Java source)",
        )
        assertTrue(
            bill
                .getMethod(
                    "toDslAllowingIncomplete",
                    String::class.java,
                    Policy::class.java,
                    Path::class.java,
                    ProfilingCoverage::class.java,
                ).modifiers
                .contains(com.tngtech.archunit.core.domain.JavaModifier.SYNTHETIC),
            "BillOfBehavior.toDslAllowingIncomplete must remain synthetic (hidden from Java source)",
        )
        assertTrue(
            result
                .getMethod(
                    "toPolicyAllowingIncomplete",
                    Policy::class.java,
                    Path::class.java,
                ).modifiers
                .contains(com.tngtech.archunit.core.domain.JavaModifier.SYNTHETIC),
            "ProfilingResult.toPolicyAllowingIncomplete must remain synthetic (hidden from Java source)",
        )
        assertTrue(
            result
                .getMethod(
                    "toDslAllowingIncomplete",
                    String::class.java,
                    Policy::class.java,
                    Path::class.java,
                ).modifiers
                .contains(com.tngtech.archunit.core.domain.JavaModifier.SYNTHETIC),
            "ProfilingResult.toDslAllowingIncomplete must remain synthetic (hidden from Java source)",
        )
    }

    @ArchTest
    fun `native installation helpers retain their original method descriptors`(allClasses: JavaClasses) {
        val socketUtils = allClasses.get(SupervisorSocketUtils::class.java)
        assertTrue(
            socketUtils.tryGetMethod("sendDescriptor", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType).isPresent,
            "SupervisorSocketUtils.sendDescriptor(int, int) must remain present",
        )
        val installer = allClasses.get(SupervisorSeccompNotifInstaller::class.java)
        assertTrue(
            installer
                .tryGetMethod(
                    "installOwned",
                    String::class.java,
                    BpfProgram::class.java,
                    Boolean::class.javaPrimitiveType,
                    Function1::class.java,
                    Function2::class.java,
                    Function0::class.java,
                    Function2::class.java,
                ).isPresent,
            "SupervisorSeccompNotifInstaller.installOwned (7-arg) must remain present",
        )
        assertTrue(
            installer
                .tryGetMethod(
                    "installOwned",
                    NativeEngine::class.java,
                    Boolean::class.javaPrimitiveType,
                    String::class.java,
                    BpfProgram::class.java,
                    Boolean::class.javaPrimitiveType,
                    Function1::class.java,
                    Function2::class.java,
                    Function0::class.java,
                    Function2::class.java,
                ).isPresent,
            "SupervisorSeccompNotifInstaller.installOwned (9-arg) must remain present",
        )
        val realInstaller = allClasses.get(RealProfilerInstaller::class.java)
        assertTrue(
            realInstaller
                .tryGetConstructor(
                    NativeEngine::class.java,
                    Boolean::class.javaPrimitiveType,
                    Function0::class.java,
                ).isPresent,
            "RealProfilerInstaller(NativeEngine, Boolean, Function0) constructor must remain present",
        )
    }

    @ArchTest
    fun `native reader retains its original constructor descriptor`(allClasses: JavaClasses) {
        val reader = allClasses.get(NativeDescriptorInputStream::class.java)
        assertTrue(
            reader
                .tryGetConstructor(
                    FileDescriptor::class.java,
                    NativeArena::class.java,
                    String::class.java,
                ).isPresent,
            "NativeDescriptorInputStream(FileDescriptor, NativeArena, String) constructor must remain present",
        )
    }

    @ArchTest
    fun `native socket reader requires an explicit memory dependency`(allClasses: JavaClasses) {
        val reader = allClasses.get(NativeSocketInputStream::class.java)
        assertTrue(
            reader.constructors.none { it.rawParameterTypes.size == 2 },
            "A native socket reader must not resolve memory from the mutable LinuxNative singleton",
        )
    }

    @ArchTest
    fun `installer accepts only an explicitly captured native context`(allClasses: JavaClasses) {
        val installer = allClasses.get(ProfilerInstaller::class.java)
        assertTrue(
            installer.methods
                .filter { it.name == "installProfilingFilterForThread" }
                .all { it.rawParameterTypes.firstOrNull()?.isEquivalentTo(ProfilerInstallationContext::class.java) == true },
            "ProfilerInstaller must not resolve a mutable LinuxNative singleton during installation",
        )
    }

    @ArchTest
    fun `socket operations require an explicit native engine`(allClasses: JavaClasses) {
        val socket = allClasses.get(ProfilerSocket::class.java)
        val methods = socket.methods.filterNot { it.name.endsWith("\$default") }
        assertTrue(
            methods.none { it.name == "connectDescriptorWithRetry" && it.rawParameterTypes.size == 3 },
            "connection setup must not snapshot the process-global native engine",
        )
        assertTrue(
            methods.none { it.name == "sendDescriptor" && it.rawParameterTypes.size == 2 },
            "descriptor sending must not snapshot the process-global native engine",
        )
    }

    @ArchTest
    fun `observation and syscall event primary constructors remain public`(allClasses: JavaClasses) {
        val observationVariants = listOf(
            ProfileObservation.Syscall::class.java,
            ProfileObservation.IoUring::class.java,
            ProfileObservation.Connect::class.java,
        )
        for (variant in observationVariants) {
            val clazz = allClasses.get(variant)
            assertTrue(
                clazz.constructors.any { it.modifiers.contains(com.tngtech.archunit.core.domain.JavaModifier.PUBLIC) },
                "${variant.name} must keep a public constructor",
            )
        }
        val syscallEvent = allClasses.get(SyscallEvent::class.java)
        assertTrue(
            syscallEvent.modifiers.contains(com.tngtech.archunit.core.domain.JavaModifier.PUBLIC),
            "SyscallEvent must remain public",
        )
        assertTrue(
            syscallEvent.constructors.any { it.modifiers.contains(com.tngtech.archunit.core.domain.JavaModifier.PUBLIC) },
            "SyscallEvent must keep a public constructor",
        )
    }
}
