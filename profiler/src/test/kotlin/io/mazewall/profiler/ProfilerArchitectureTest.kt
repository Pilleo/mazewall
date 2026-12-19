package io.mazewall.profiler.api
import com.tngtech.archunit.base.DescribedPredicate
import com.tngtech.archunit.core.domain.JavaMethod
import com.tngtech.archunit.core.domain.JavaMethodCall
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.core.importer.Location
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.LocationProvider
import com.tngtech.archunit.lang.ArchCondition
import com.tngtech.archunit.lang.ConditionEvents
import com.tngtech.archunit.lang.SimpleConditionEvent
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noMethods
import io.mazewall.platform.engine.*
import io.mazewall.platform.syscall.*
import io.mazewall.profiler.api.*
import io.mazewall.profiler.api.ObservationConstructorContract
import io.mazewall.profiler.api.SyscallEvent
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.internal.engine.ProfilerDaemonEngine
import io.mazewall.profiler.internal.engine.ProfilerSessionHandler
import io.mazewall.profiler.internal.engine.SyscallEventConstructorContract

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
)
class ProfilerArchitectureTest {
    @ArchTest
    fun `raw FFM stays in profiler ffi packages`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideOutsideOfPackages("io.mazewall.profiler.ffi..")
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
            .areAssignableTo(io.mazewall.profiler.api.PathResolution::class.java)
            .or()
            .areAssignableTo(io.mazewall.profiler.api.PathResolutionFailure::class.java)
            .or()
            .areAssignableTo(io.mazewall.profiler.api.PathResolutionCause::class.java)
            .or()
            .areAssignableTo(io.mazewall.profiler.internal.engine.PathStringRead::class.java)
            .should()
            .dependOnClassesThat()
            .resideInAnyPackage("java.lang.foreign..", "io.mazewall.ffi.memory..")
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

        noMethods()
            .that()
            .areDeclaredIn(ProfilerSessionHandler::class.java)
            .should()
            .haveNameMatching("processNotification.*")
            .because("Legacy synchronous processNotification must stay deleted in favor of the nonblocking beginNotification reactor path.")
            .check(allClasses)
    }

    @ArchTest
    fun `public profiler types do not take MemorySegment`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        methods()
            .that()
            .arePublic()
            .and()
            .areDeclaredInClassesThat()
            .arePublic()
            .and()
            .areDeclaredInClassesThat()
            .resideInAPackage("io.mazewall.profiler.api..")
            .should()
            .notHaveRawParameterTypes(java.lang.foreign.MemorySegment::class.java)
            .because("Operator-facing profiler types must not expose FFM MemorySegment; handshake I/O stays internal.")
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
    fun observationAndEbpfOutcomesHaveAClosedSubclassSet(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        val expected = mapOf(
            "io.mazewall.profiler.api.ConnectResolution" to setOf(
                "io.mazewall.profiler.api.ConnectResolution\$NotApplicable",
                "io.mazewall.profiler.api.ConnectResolution\$Resolved",
                "io.mazewall.profiler.api.ConnectResolution\$Failed",
            ),
            "io.mazewall.profiler.internal.engine.ProfilerAckOutcome" to setOf(
                "io.mazewall.profiler.internal.engine.ProfilerAckOutcome\$Acknowledged",
                "io.mazewall.profiler.internal.engine.ProfilerAckOutcome\$PassThroughRequested",
                "io.mazewall.profiler.internal.engine.ProfilerAckOutcome\$Rejected",
            ),
            "io.mazewall.profiler.internal.TraceCommandWriteResult" to setOf(
                "io.mazewall.profiler.internal.TraceCommandWriteResult\$Written",
                "io.mazewall.profiler.internal.TraceCommandWriteResult\$NativeFailure",
                "io.mazewall.profiler.internal.TraceCommandWriteResult\$ShortWrite",
                "io.mazewall.profiler.internal.TraceCommandWriteResult\$Threw",
            ),
            "io.mazewall.profiler.api.PathResolution" to setOf(
                "io.mazewall.profiler.api.PathResolution\$NotApplicable",
                "io.mazewall.profiler.api.PathResolution\$Resolved",
                "io.mazewall.profiler.api.PathResolution\$Partial",
                "io.mazewall.profiler.api.PathResolution\$Failed",
            ),
            "io.mazewall.profiler.api.PathResolutionFailure\$Reason" to setOf(
                "io.mazewall.profiler.api.PathResolutionFailure\$Reason\$VmReadDenied",
                "io.mazewall.profiler.api.PathResolutionFailure\$Reason\$Missing",
                "io.mazewall.profiler.api.PathResolutionFailure\$Reason\$DirFdUnresolved",
                "io.mazewall.profiler.api.PathResolutionFailure\$Reason\$Truncated",
            ),
            "io.mazewall.profiler.internal.engine.PathStringRead" to setOf(
                "io.mazewall.profiler.internal.engine.PathStringRead\$Text",
                "io.mazewall.profiler.internal.engine.PathStringRead\$Missing",
                "io.mazewall.profiler.internal.engine.PathStringRead\$Denied",
                "io.mazewall.profiler.internal.engine.PathStringRead\$Truncated",
            ),
            "io.mazewall.profiler.api.ProfileObservation" to setOf(
                "io.mazewall.profiler.api.ProfileObservation\$Syscall",
                "io.mazewall.profiler.api.ProfileObservation\$IoUring",
                "io.mazewall.profiler.api.ProfileObservation\$Connect",
            ),
            "io.mazewall.profiler.api.EbpfLoad" to setOf(
                "io.mazewall.profiler.api.EbpfLoad\$Available",
                "io.mazewall.profiler.api.EbpfLoad\$UserNamespaceRoot",
                "io.mazewall.profiler.api.EbpfLoad\$Denied",
            ),
        )
        for ((parent, kids) in expected) {
            val actual = allClasses
                .filter { it.isAssignableTo(parent) && it.name != parent }
                .filter { "\$\$" !in it.name && !it.name.contains("DefaultImpls") }
                .map { it.name }
                .toSet()
            org.junit.jupiter.api.Assertions.assertEquals(
                kids,
                actual,
                "Closed subclass set for $parent changed.",
            )
        }
    }

    @ArchTest
    fun `native-only transport for SCM_RIGHTS`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.profiler.internal.engine..")
            .should()
            .accessClassesThat()
            .resideInAPackage("java.net..")
            .because("Profiler transport must use LinuxNative for descriptor passing via SCM_RIGHTS.")
            .check(allClasses)
    }

    @ArchTest
    fun `virtual threads are banned in production code`(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.profiler..")
            .should()
            .callMethodWhere(
                object : DescribedPredicate<JavaMethodCall>("calls to virtual thread creation APIs") {
                    override fun test(input: JavaMethodCall): Boolean {
                        val owner = input.target.owner
                        val name = input.target.name
                        return (
                            owner.isAssignableTo(java.util.concurrent.Executors::class.java) &&
                                name == "newVirtualThreadPerTaskExecutor"
                        ) ||
                            (
                                owner.isAssignableTo(java.lang.Thread::class.java) &&
                                    (name == "ofVirtual" || name == "startVirtualThread")
                            )
                    }
                },
            ).because("Virtual thread executors are not permitted in production runtime paths of mazewall profiler")
            .check(allClasses)
    }
}
