package dev.mazewall.profiler.api
import com.tngtech.archunit.core.domain.JavaMethod
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.core.importer.Location
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.ArchTests
import com.tngtech.archunit.junit.CacheMode
import com.tngtech.archunit.junit.LocationProvider
import com.tngtech.archunit.lang.ArchCondition
import com.tngtech.archunit.lang.ConditionEvents
import com.tngtech.archunit.lang.SimpleConditionEvent
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.internal.engine.ProfilerDaemonEngine
import dev.mazewall.profiler.internal.engine.ProfilerSessionHandler

class ProfilerCompiledTestOutputs : ImportOption {
    override fun includes(location: Location): Boolean =
        listOf("/classes/kotlin/test/", "/classes/java/test/", "/test-classes/")
            .none(location::contains)
}

class ProfilerProductionLocations : LocationProvider {
    override fun get(type: Class<*>): Set<Location> {
        return setOf(Location.of(ProfilerSessionHandler::class.java.protectionDomain.codeSource.location))
    }
}

@AnalyzeClasses(
    locations = [ProfilerProductionLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, ProfilerCompiledTestOutputs::class],
    // Sole @AnalyzeClasses suite in :profiler:test; PER_CLASS reuses one import across bundled
    // ArchTests while releasing the heap graph before the remaining test classes run.
    cacheMode = CacheMode.PER_CLASS,
)
class ProfilerArchitectureTest {
    @ArchTest
    val profilerEncapsulationRules: ArchTests = ArchTests.`in`(ProfilerEncapsulationArchitectureTest::class.java)

    @ArchTest
    fun `raw FFM stays in profiler ffi packages`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideOutsideOfPackages("dev.mazewall.profiler.ffi..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("java.lang.foreign..")
            .because("profiler protocol and domain code must not expose raw FFM types; native handling belongs behind profiler FFI packages")
            .check(allClasses)
    }

    @ArchTest
    fun `no FFM segments leak across trace event boundaries`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .areAssignableTo(TraceEvent::class.java)
            .or()
            .areAssignableTo(SyscallEvent::class.java)
            .or()
            .areAssignableTo(dev.mazewall.profiler.api.PathResolution::class.java)
            .or()
            .areAssignableTo(dev.mazewall.profiler.api.PathResolutionFailure::class.java)
            .or()
            .areAssignableTo(dev.mazewall.profiler.api.PathResolutionCause::class.java)
            .or()
            .areAssignableTo(dev.mazewall.profiler.internal.engine.PathStringRead::class.java)
            .should()
            .dependOnClassesThat()
            .resideInAnyPackage("java.lang.foreign..", "dev.mazewall.ffi.memory..")
            .because(
                "To prevent memory segment lifetime leaks and native memory finalization GC overhead, all trace events must strictly hold and pass JVM heap-only data, never referencing FFM MemorySegment or internal native memory classes.",
            ).check(allClasses)
    }

    @ArchTest
    fun `handshake ordering (0xAC Protocol)`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        val requireAckBeforeReply = object : ArchCondition<JavaMethod>("poll ControlSocketExchange and decode ProfilerAckOutcome before handleAckOutcome") {
            override fun check(
                method: JavaMethod,
                events: ConditionEvents,
            ) {
                val calls = method.methodCallsFromSelf
                val pollLine = calls.filter { it.target.owner.simpleName == "ControlSocketExchange" && it.target.name == "poll" }.minOfOrNull { it.lineNumber }
                val decodeLine = calls
                    .filter {
                        it.target.owner.name
                    .contains("ProfilerAckOutcome") && it.target.name == "decode"
                }.minOfOrNull { it.lineNumber }
                val handleLine = calls.filter { it.target.name == "handleAckOutcome" }.minOfOrNull { it.lineNumber }
                val valid = pollLine != null && decodeLine != null && handleLine != null && pollLine < handleLine && decodeLine <= handleLine
                if (!valid) {
                    events.add(
                        SimpleConditionEvent.violated(
                            method,
                            "Method ${method.fullName} must poll ControlSocketExchange and decode ProfilerAckOutcome before handleAckOutcome (poll=$pollLine, decode=$decodeLine, handle=$handleLine).",
                        ),
                    )
                }
            }
        }

        methods()
            .that()
            .areDeclaredInClassesThat()
            .haveNameMatching(".*ProfilerSessionHandler\\\$ActiveNotificationWork")
            .and()
            .haveNameMatching("advanceAck.*")
            .should(requireAckBeforeReply)
            .because("We must wait for the JVM to ack the trace before continuing the thread, to avoid deadlocks.")
            .check(allClasses)
    }

    @ArchTest
    fun `reactor loop statelessness`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        classes()
            .that()
            .areAssignableTo(ProfilerDaemonEngine::class.java)
            .should()
            .haveOnlyFinalFields()
            .because("The reactor loop must remain stateless to support concurrent profiling sessions.")
            .check(allClasses)
    }

    @ArchTest
    fun `native-only transport for SCM_RIGHTS`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.profiler.internal.engine..")
            .should()
            .accessClassesThat()
            .resideInAPackage("java.net..")
            .because("Profiler transport must use LinuxNative for descriptor passing via SCM_RIGHTS.")
            .check(allClasses)
    }
}
