package dev.mazewall.enforcer.api

import com.tngtech.archunit.base.DescribedPredicate
import com.tngtech.archunit.core.domain.JavaMethodCall
import com.tngtech.archunit.core.importer.ClassFileImporter
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.core.importer.Location
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.ArchTests
import com.tngtech.archunit.junit.CacheMode
import com.tngtech.archunit.junit.LocationProvider
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.internal.supervisor.SocketHelperPool
import dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import dev.mazewall.enforcer.internal.supervisor.SupervisorRoute
import dev.mazewall.enforcer.internal.supervisor.TraceeAuthorityExecution
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * ArchUnit's stock test filter recognizes conventional source locations but not Gradle's
 * compiled Kotlin test output.  Without this filter, fixture classes are audited as production.
 */
class DoNotIncludeCompiledTestOutputs : ImportOption {
    override fun includes(location: Location): Boolean =
        listOf("/classes/kotlin/test/", "/classes/java/test/", "/test-classes/")
            .none(location::contains)
}

/** Imports the production output of the two modules that define mazewall's implementation. */
class MazewallProductionLocations : LocationProvider {
    override fun get(type: Class<*>): Set<Location> =
        setOf(SupervisorRoute::class.java, NotificationProgress::class.java)
            .map { Location.of(it.protectionDomain.codeSource.location) }
            .toSet()
}

@AnalyzeClasses(
    locations = [MazewallProductionLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, DoNotIncludeCompiledTestOutputs::class],
    // Sole @AnalyzeClasses suite in :enforcer:test; PER_CLASS reuses one import across bundled
    // ArchTests while releasing the heap graph before the remaining test classes run.
    cacheMode = CacheMode.PER_CLASS,
)
class ArchitectureTest {
    @ArchTest
    val supervisorReplyRules: ArchTests = ArchTests.`in`(SupervisorReplyArchitectureTest::class.java)

    @ArchTest
    val containmentAckPathRules: ArchTests = ArchTests.`in`(ContainmentAckPathArchitectureTest::class.java)

    @ArchTest
    val enforcerEncapsulationRules: ArchTests = ArchTests.`in`(EnforcerEncapsulationArchitectureTest::class.java)

    private class UnrelatedThreadSpawn {
        fun unrelated() {
            Thread {}
            java.util.concurrent.Executors
                .newSingleThreadExecutor()
                .shutdown()
        }
    }

    private class UnrelatedThreadPoolExecutorSpawn {
        fun unrelated() = ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS, LinkedBlockingQueue()).shutdown()
    }

    private class UnrelatedForkJoinPoolSpawn {
        fun unrelated() = ForkJoinPool(1).shutdown()
    }

    private fun importNegativeControl(vararg types: Class<*>): com.tngtech.archunit.core.domain.JavaClasses = NEGATIVE_CONTROL_IMPORTER.importClasses(*types)

    @org.junit.jupiter.api.Test
    fun `thread and standard executor ban detects raw thread and executor usage`() {
        for (fixture in listOf(
            UnrelatedThreadSpawn::class.java,
            UnrelatedThreadPoolExecutorSpawn::class.java,
            UnrelatedForkJoinPoolSpawn::class.java,
        )) {
            val classes = importNegativeControl(fixture)
            org.junit.jupiter.api
                .assertThrows<AssertionError> { javaLangThreadAndStandardExecutorsAreBannedInProductionCode(classes) }
        }
    }

    @ArchTest
    val retainedRulesetStoreHasNoCalls =
        methods()
            .that()
            .areDeclaredInClassesThat()
            .haveFullyQualifiedName("dev.mazewall.landlock.PreparedLandlock")
            .and()
            .haveName("retainAcquiredRuleset")
            .should(object : com.tngtech.archunit.lang.ArchCondition<com.tngtech.archunit.core.domain.JavaMethod>("be private and call-free") {
                override fun check(
                    item: com.tngtech.archunit.core.domain.JavaMethod,
                    events: com.tngtech.archunit.lang.ConditionEvents,
                ) {
                    val valid = com.tngtech.archunit.core.domain.JavaModifier.PRIVATE in item.modifiers && item.callsFromSelf.isEmpty()
                    events.add(
                        com.tngtech.archunit.lang
                        .SimpleConditionEvent(item, valid, "${item.fullName} must be a private call-free store"),
                    )
                }
            })

    @ArchTest
    fun supervisorRouteHelpersMustNotLeakOutsideTheirPackage(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        listOf(
            SocketHelperPool::class.java,
            TraceeAuthorityExecution::class.java,
        ).forEach { helper ->
            noClasses()
                .that()
                .resideOutsideOfPackage("dev.mazewall.enforcer.internal.supervisor..")
                .should()
                .dependOnClassesThat()
                .haveFullyQualifiedName(helper.name)
                .because("supervisor route execution must cross its dispatcher boundary")
                .check(allClasses)
        }
    }

    @ArchTest
    fun seccompAndLandlockLogicMustUseNativeEngineTraits(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAnyPackage("dev.mazewall.seccomp..", "dev.mazewall.landlock..")
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("calls to LinuxNative implementation methods") {
                override fun test(input: JavaMethodCall): Boolean {
                    return input.target.owner.isAssignableTo(LinuxNative::class.java) &&
                        input.target.name !in listOf(
                        "getFileSystem",
                            "getNetworking",
                            "getProcess",
                            "getMemory",
                            "getRaw",
                             "getBpf",
                            "snapshot", // immutable NativeEngine trait selection; never direct native I/O
                        "isRealEngineActive", // metadata-only probe (issue-20260823-172003), not an I/O bypass
                    )
                }
            })
            .because("direct calls to LinuxNative implementation bypass the testable NativeEngine abstraction")
            .check(allClasses)
    }

    @ArchTest
    fun supervisorInstallerMustUseItsCapturedNativeRuntime(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .haveFullyQualifiedName(SupervisorInstaller::class.java.name)
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("direct LinuxNative runtime access") {
                override fun test(input: JavaMethodCall): Boolean =
                    input.target.owner.isAssignableTo(LinuxNative::class.java) &&
                        input.target.name != "snapshot"
            })
            .because("supervised installation must retain one caller-supplied NativeEngine for its complete lifecycle")
            .check(allClasses)
    }

    @ArchTest
    fun plainSeccompPipelineMustUseItsCapturedNativeRuntime(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .haveNameMatching("dev\\.mazewall\\.seccomp\\.(PureJavaBpfEngine|SeccompInstallationState)(\\$.*)?")
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("mutable LinuxNative trait lookups inside the plain pipeline") {
                override fun test(input: JavaMethodCall): Boolean =
                    input.target.owner.isAssignableTo(LinuxNative::class.java) &&
                        input.target.name in setOf("getFileSystem", "getNetworking", "getProcess", "getMemory", "getRaw", "getBpf")
            })
            .because("packing, application, retries, fallback and verification must use the same captured backend")
            .check(allClasses)
    }

    @ArchTest
    fun rawFfmTypesMustResideInFfiPackages(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        // issue-20260823-172006: all raw java.lang.foreign usage must live in dev.mazewall.ffi..
        // (platform owns generic ABI/engine primitives; enforcer owns domain structures).
        noClasses()
            .that()
            .resideOutsideOfPackages("dev.mazewall.ffi..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("java.lang.foreign..")
            .because("raw FFM access must be isolated to dev.mazewall.ffi.. per docs/architecture/overview.md")
            .check(allClasses)
    }

    @ArchTest
    fun productionLocationsIncludeEnforcerAndPlatform(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        val representatives =
            mapOf(
                "enforcer" to "dev.mazewall.enforcer.api.ContainedExecutors",
                "platform" to "dev.mazewall.platform.engine.LinuxNative",
            )
        representatives.forEach { (module, representative) ->
            org.junit.jupiter.api.Assertions.assertTrue(
                allClasses.any { it.name == representative },
                "MazewallProductionLocations must include $module production classes ($representative)",
            )
        }
    }

    @ArchTest
    fun rawSyscallOperationsMustOnlyBeUsedByAllowedPackages(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideOutsideOfPackages(
                "dev.mazewall.seccomp..",
                "dev.mazewall.landlock..",
                "dev.mazewall.enforcer.internal.supervisor..",
                "dev.mazewall.enforcer.internal.ffi..",
                "dev.mazewall.ffi.enforcer.networking..",
                "dev.mazewall.ffi.networking..",
                "dev.mazewall.ffi.enforcer.internal..",
                "dev.mazewall.ffi.internal..",
                "dev.mazewall.platform.engine..",
                "dev.mazewall.platform.socket..",
                "dev.mazewall.platform.subprocess..",
                "dev.mazewall.platform.seccomp.daemon..",
                "dev.mazewall.platform.seccomp..",
            ).should()
            .dependOnClassesThat()
            .haveFullyQualifiedName(RawSyscallOperations::class.java.name)
            .because("Raw system call operations are sensitive and must only be used by core enforcer/profiler components")
            .check(allClasses)
    }

    @ArchTest
    fun isDirectContainmentViolationShouldOnlyBeCalledByTraversalMethods(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        methods()
            .that()
            .haveName("isDirectContainmentViolation")
            .should()
            .onlyBeCalled()
            .byMethodsThat(
                DescribedPredicate.describe("matching name") {
                    it != null && (it.name.matches(Regex("isViolation|isKernelObservedViolation|diagnose|findInferredViolation")))
                },
            ).because("traversal methods correctly handle cause chains which direct checks might skip")
            .check(allClasses)
    }

    @ArchTest
    fun sandboxedCodeMustNotUseLazyStringConcatenation(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.enforcer.internal..")
            .should()
            .dependOnClassesThat()
            .haveFullyQualifiedName("java.lang.invoke.StringConcatFactory")
            .because("String concatenation inside sandboxed threads triggers lazy classloading and JVM EPERM crashes.")
            .check(allClasses)
    }

    @ArchTest
    fun sandboxedCodeMustNotTriggerClassLoading(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.enforcer.internal..")
            .should()
            .dependOnClassesThat()
            .belongToAnyOf(
                ClassLoader::class.java,
            ).because("Classloading inside seccomp-restricted threads triggers mmap/mprotect which fails with EPERM.")
            .check(allClasses)
    }

    @ArchTest
    fun rawMemorySegmentAccessMustBeEncapsulated(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall..")
            .and()
            .resideOutsideOfPackages("dev.mazewall.ffi..", "dev.mazewall.ffi.memory..")
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("calls to MemorySegment.get or set") {
                override fun test(input: JavaMethodCall): Boolean {
                    return input.target.owner.isAssignableTo("java.lang.foreign.MemorySegment") &&
                        (input.target.name == "get" || input.target.name == "set")
                }
            })
            .because("raw memory access via get/set bypasses compile-time safety. Use dev.mazewall.ffi.memory wrappers instead.")
            .check(allClasses)
    }

    @ArchTest
    fun memorySegmentReinterpretIsBanned(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall..")
            .and()
            .resideOutsideOfPackages("dev.mazewall.ffi.memory..")
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("calls to MemorySegment.reinterpret") {
                override fun test(input: JavaMethodCall): Boolean {
                    return input.target.owner.isAssignableTo("java.lang.foreign.MemorySegment") &&
                        input.target.name == "reinterpret"
                }
            })
            .because("reinterpreting memory segments bypasses safety bounds. Encapsulate within dev.mazewall.ffi.memory instead.")
            .check(allClasses)
    }

    @ArchTest
    fun nativeScopeMustNotReturnMemorySegment(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        methods()
            .that()
            .haveName("nativeScope")
            .should()
            .haveRawReturnType(
                DescribedPredicate.describe("not a MemorySegment or ManagedSegment") {
                it != null &&
                    !it.isAssignableTo("java.lang.foreign.MemorySegment") &&
                    !it.isAssignableTo("dev.mazewall.ffi.memory.ManagedSegment")
            },
            ).because("nativeScope must not leak segments beyond their arena lifetime.")
            .allowEmptyShould(true)
            .check(allClasses)
    }

    @ArchTest
    fun domainLogicMustHandleSyscallResults(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        methods()
            .that()
            .areDeclaredInClassesThat()
            .resideInAnyPackage("dev.mazewall.seccomp..", "dev.mazewall.landlock..", "dev.mazewall.enforcer.internal.supervisor..")
            .and()
            .haveNameNotMatching(".*\\\$.*") // Ignore Kotlin internal mangled names
            .should()
            .notHaveRawReturnType(LinuxNative.SyscallResult::class.java)
            .allowEmptyShould(true)
            .because("Domain logic must not leak raw SyscallResult objects to callers. They must be handled internally.")
            .check(allClasses)
    }

    @ArchTest
    fun bigEndianMemoryWritesMustOnlyBeCalledByNetworkOrderBuffer(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideOutsideOfPackages("dev.mazewall.ffi.enforcer.networking..", "dev.mazewall.ffi.networking..")
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("calls to Big Endian write helpers") {
                override fun test(input: JavaMethodCall): Boolean {
                    return input.target.owner.name
                        .startsWith("dev.mazewall.ffi.memory.MemoryWrappersKt") &&
                        input.target.name.contains("BigEndian")
                }
            })
            .because("Big Endian write helpers must be encapsulated within NetworkOrderBuffer to enforce compile-time ordering.")
            .check(allClasses)
    }

    @ArchTest
    fun jvmStackInspectorMustHavePrimitiveDependenciesOnly(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        classes()
            .that()
            .haveFullyQualifiedName("dev.mazewall.enforcer.internal.supervisor.JvmStackInspector")
            .should()
            .onlyDependOnClassesThat(
                object : DescribedPredicate<com.tngtech.archunit.core.domain.JavaClass>("only allow primitive/JDK types, Intrinsics, Metadata and ScopingValidationState") {
                    override fun test(input: com.tngtech.archunit.core.domain.JavaClass): Boolean {
                        val name = input.name
                        return name == "dev.mazewall.enforcer.internal.supervisor.JvmStackInspector" ||
                            name == "dev.mazewall.enforcer.internal.supervisor.ScopingValidationState" ||
                            name == "dev.mazewall.enforcer.internal.supervisor.ScopingValidationState\$SafeToValidate" ||
                            name == "dev.mazewall.enforcer.internal.supervisor.ScopingValidationState\$SafeToValidate\$Companion" ||
                            name == "java.lang.Object" ||
                            name == "java.lang.String" ||
                            name == "java.lang.StackTraceElement" ||
                            name == "java.lang.Thread" ||
                            name == "java.util.List" ||
                            name == "java.util.Collection" ||
                            name == "java.util.ArrayList" ||
                            name == "java.lang.Exception" ||
                            name == "org.jetbrains.annotations.NotNull" ||
                            name == "org.jetbrains.annotations.Nullable" ||
                            name == "kotlin.jvm.internal.Intrinsics" ||
                            name == "kotlin.jvm.internal.DefaultConstructorMarker" ||
                            name == "kotlin.Metadata" ||
                            name.startsWith("[")
                    }
                },
            ).because("Any other dependencies in JvmStackInspector could trigger classloading during validation and deadlock the JVM.")
            .check(allClasses)
    }

    @ArchTest
    fun scopingValidationStateMustHavePrimitiveDependenciesOnly(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        classes()
            .that(object : DescribedPredicate<com.tngtech.archunit.core.domain.JavaClass>("are ScopingValidationState types") {
                override fun test(input: com.tngtech.archunit.core.domain.JavaClass): Boolean {
                    return input.name.contains("ScopingValidationState")
                }
            })
            .should()
            .onlyDependOnClassesThat(
                object : DescribedPredicate<com.tngtech.archunit.core.domain.JavaClass>("only allow primitive/JDK types, Intrinsics, List and Metadata") {
                    override fun test(input: com.tngtech.archunit.core.domain.JavaClass): Boolean {
                        val name = input.name
                        return name.startsWith("dev.mazewall.enforcer.internal.supervisor.ScopingValidationState") ||
                            name == "java.lang.Object" ||
                            name == "java.lang.String" ||
                            name == "java.lang.StackTraceElement" ||
                            name == "java.util.List" ||
                            name == "java.lang.Exception" ||
                            name == "org.jetbrains.annotations.NotNull" ||
                            name == "org.jetbrains.annotations.Nullable" ||
                            name == "kotlin.jvm.internal.Intrinsics" ||
                            name == "kotlin.jvm.internal.DefaultConstructorMarker" ||
                            name == "kotlin.Metadata" ||
                            name.startsWith("[")
                    }
                },
            ).because("Any other dependencies in ScopingValidationState could trigger classloading during validation and deadlock the JVM.")
            .check(allClasses)
    }

    @ArchTest
    fun scopingPolicyAuthorizeMustOnlyBeCalledByJVMValidationListener(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall..")
            .and()
            .haveSimpleNameNotStartingWith("JVMValidationListener")
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("calls to StacktraceScopingPolicy.authorize") {
                override fun test(input: JavaMethodCall): Boolean {
                    return input.target.owner.isAssignableTo(StacktraceScopingPolicy::class.java) &&
                        input.target.name == "authorize"
                }
            })
            .because("Only JVMValidationListener is allowed to invoke authorize to ensure it is guarded by the ClassLoader deadlock bypass.")
            .check(allClasses)
    }

    @ArchTest
    fun javaLangThreadAndStandardExecutorsAreBannedInProductionCode(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall..")
            .and(object : DescribedPredicate<com.tngtech.archunit.core.domain.JavaClass>("are not part of core orchestration classes") {
                override fun test(input: com.tngtech.archunit.core.domain.JavaClass): Boolean {
                    val name = input.name
                    return (
                        name != "dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon" &&
                        !name.startsWith("dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon$") &&
                        "JvmChildProcess" !in name &&
                        "SeccompDaemonEngine" !in name &&
                        "SupervisorSeccompNotifInstaller" !in name &&
                        "JVMValidationListener" !in name &&
                        "SubprocessEpollPoller" !in name &&
                        name != "dev.mazewall.platform.process.ChildStartupTransaction" &&
                        !name.startsWith("dev.mazewall.platform.process.ChildStartupTransaction$") &&
                        name != "dev.mazewall.enforcer.api.execution.ManagedRuntime" &&
                        !name.startsWith("dev.mazewall.enforcer.api.execution.ManagedRuntime$") &&
                        name != "dev.mazewall.enforcer.internal.execution.OwnedDomain" &&
                        !name.startsWith("dev.mazewall.enforcer.internal.execution.OwnedDomain$") &&
                        name != "dev.mazewall.enforcer.internal.execution.PreparedRetirement" &&
                        !name.startsWith("dev.mazewall.enforcer.internal.execution.PreparedRetirement$") &&
                        name != "dev.mazewall.enforcer.internal.supervisor.SocketHelperPool" &&
                        !name.startsWith("dev.mazewall.enforcer.internal.supervisor.SocketHelperPool$") &&
                        name != "dev.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime" &&
                        !name.startsWith("dev.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime$") &&
                        name != "dev.mazewall.enforcer.internal.supervisor.SupervisorInstallationLifetime" &&
                        !name.startsWith("dev.mazewall.enforcer.internal.supervisor.SupervisorInstallationLifetime$") &&
                        name != "dev.mazewall.enforcer.subprocess.EphemeralSpawnHandoff" &&
                        !name.startsWith("dev.mazewall.enforcer.subprocess.EphemeralSpawnHandoff$") &&
                        name != "dev.mazewall.enforcer.subprocess.SandboxedProcessSupport" &&
                        !name.startsWith("dev.mazewall.enforcer.subprocess.SandboxedProcessSupport$")
                    )
                }
            })
            .should()
            .callConstructorWhere(object : DescribedPredicate<com.tngtech.archunit.core.domain.JavaConstructorCall>("calls to Thread or standard Executor constructors") {
                override fun test(input: com.tngtech.archunit.core.domain.JavaConstructorCall): Boolean {
                    val owner = input.target.owner
                    return owner.isAssignableTo(java.lang.Thread::class.java) ||
                        (
                            owner.isAssignableTo(java.util.concurrent.ExecutorService::class.java) &&
                            owner.name.startsWith("java.util.concurrent.")
                        )
                }
            })
            .orShould()
            .callMethodWhere(object : DescribedPredicate<com.tngtech.archunit.core.domain.JavaMethodCall>("calls to Thread or standard Executors factory methods") {
                override fun test(input: com.tngtech.archunit.core.domain.JavaMethodCall): Boolean {
                    val owner = input.target.owner
                    return owner.isAssignableTo(java.util.concurrent.Executors::class.java) ||
                        (
                            owner.isAssignableTo(java.lang.Thread::class.java) &&
                            input.target.name in setOf("startVirtualThread", "ofVirtual", "ofPlatform")
                        )
                }
            })
            .because(
                "Direct creation of Thread or standard Executors ignores mazewall's containment states and structured concurrency requirements, leading to context leaks. Use ContainedExecutors instead.",
            ).check(allClasses)
    }

    @org.junit.jupiter.api.Test
    fun ffmApiMustBeIsolatedToFfiPackageRuleDetectsViolation() {
        val classes = importNegativeControl(dummy.violator.DummyViolatingClass::class.java)
        org.junit.jupiter.api.assertThrows<AssertionError> {
            rawFfmTypesMustResideInFfiPackages(classes)
        }
    }

    @ArchTest
    fun methodHandleInvokeExactMustBeEncapsulatedInSyscallInvoker(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall..")
            .and(object : DescribedPredicate<com.tngtech.archunit.core.domain.JavaClass>("is not a *SyscallInvoker") {
                override fun test(input: com.tngtech.archunit.core.domain.JavaClass): Boolean {
                    return input.name != "dev.mazewall.ffi.internal.SyscallInvoker" &&
                        input.name != "dev.mazewall.ffi.internal.SubprocessSyscallInvoker" &&
                        input.name != "dev.mazewall.ffi.internal.MemorySyscallInvoker" &&
                        input.name != "dev.mazewall.ffi.internal.ProcessSyscallInvoker" &&
                        input.name != "dev.mazewall.ffi.internal.ExtendedAttributeSyscallInvoker" &&
                        input.name != "dev.mazewall.ffi.internal.RawHandshakeSyscallInvoker"
                }
            })
            .should()
            .callMethodWhere(object : DescribedPredicate<JavaMethodCall>("calls to MethodHandle.invokeExact") {
                override fun test(input: JavaMethodCall): Boolean {
                    return input.target.owner.isAssignableTo("java.lang.invoke.MethodHandle") &&
                        input.target.name == "invokeExact"
                }
            })
            .because("MethodHandle.invokeExact must only be called within SyscallInvoker to ensure atomic errno capture.")
            .check(allClasses)
    }

    @ArchTest
    fun operatorApiMustNotDependOnUserNotifProtocolTypes(allClasses: com.tngtech.archunit.core.domain.JavaClasses) {
        noClasses()
            .that()
            .resideInAnyPackage("dev.mazewall.enforcer.api..")
            .should()
            .dependOnClassesThat()
            .haveNameMatching(
                "dev\\.mazewall\\.platform\\.seccomp\\.(SupervisedKind|UserNotifReply|SeccompNotifications|SeccompNotification)(\\$.*)?",
            ).because(
                "USER_NOTIF protocol types are cross-module internals, not operator API. " +
                    "Call Policy / ContainedExecutors instead.",
            ).check(allClasses)
    }

    companion object {
        private val NEGATIVE_CONTROL_IMPORTER = ClassFileImporter()
    }
}
