package dev.mazewall.profiler.api

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.junit.ArchTest
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.profiler.internal.NativeSocketInputStream
import dev.mazewall.profiler.internal.engine.ProfilerInstallationContext
import dev.mazewall.profiler.internal.engine.ProfilerInstaller
import dev.mazewall.profiler.internal.engine.RealProfilerInstaller
import java.nio.file.Path
import kotlin.test.assertTrue

class ProfilerEncapsulationArchitectureTest {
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
                    Boolean::class.javaPrimitiveType,
                ).modifiers
                .contains(JavaModifier.SYNTHETIC),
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
                    Boolean::class.javaPrimitiveType,
                ).modifiers
                .contains(JavaModifier.SYNTHETIC),
            "BillOfBehavior.toDslAllowingIncomplete must remain synthetic (hidden from Java source)",
        )
        assertTrue(
            result
                .getMethod(
                    "toPolicyAllowingIncomplete",
                    Policy::class.java,
                    Path::class.java,
                    Boolean::class.javaPrimitiveType,
                ).modifiers
                .contains(JavaModifier.SYNTHETIC),
            "ProfilingResult.toPolicyAllowingIncomplete must remain synthetic (hidden from Java source)",
        )
        assertTrue(
            result
                .getMethod(
                    "toDslAllowingIncomplete",
                    String::class.java,
                    Policy::class.java,
                    Path::class.java,
                    Boolean::class.javaPrimitiveType,
                ).modifiers
                .contains(JavaModifier.SYNTHETIC),
            "ProfilingResult.toDslAllowingIncomplete must remain synthetic (hidden from Java source)",
        )
    }

    @ArchTest
    fun `RealProfilerInstaller retains its original constructor descriptor`(allClasses: JavaClasses) {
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
}
