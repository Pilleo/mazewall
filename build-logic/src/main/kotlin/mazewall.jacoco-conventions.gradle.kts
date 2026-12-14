import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.PrepareOwnedChildCoverageAction
import io.mazewall.build.resolveKernelLane
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.testing.Test
import org.gradle.testing.jacoco.plugins.JacocoPluginExtension
import org.gradle.testing.jacoco.plugins.JacocoTaskExtension
import org.gradle.testing.jacoco.tasks.JacocoCoverageVerification
import org.gradle.testing.jacoco.tasks.JacocoReport

plugins {
    jacoco
}

val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")
extensions.configure<JacocoPluginExtension> {
    toolVersion = libs.findVersion("jacoco").get().requiredVersion
}

val jacocoHtml =
    providers
        .gradleProperty("mazewall.jacoco.html")
        .map { it.equals("true", ignoreCase = true) }
        .getOrElse(false)

tasks.withType<JacocoReport>().configureEach {
    reports {
        xml.required.set(true)
        html.required.set(jacocoHtml)
    }
}

if (project != rootProject && !project.path.startsWith(":demos:") && project.path != ":detekt-rules") {
    val jacocoExcludes =
        listOf(
            "**/io/mazewall/RealNative*",
            "**/io/mazewall/RealTransactionManager*",
            "**/io/mazewall/enforcer/JvmFloorWorkload*",
            "**/io/mazewall/enforcer/internal/supervisor/JVMValidationListener*",
            "**/io/mazewall/ffi/networking/SupervisorSeccompNotifInstaller*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorSessionHandler*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorDaemonEngine*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorInstaller*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon*",
            "**/io/mazewall/profiler/internal/engine/ProfilerDaemonEngine*",
            "**/io/mazewall/profiler/internal/engine/RealProfilerTransport*",
            "**/io/mazewall/profiler/internal/ProfilerTraceListener*",
            "**/io/mazewall/profiler/internal/ProfilerDaemonManager*",
            "**/io/mazewall/profiler/triage/DiagnosticTriageRunner*",
            "**/io/mazewall/orchestrator/OrchestratorDaemonKt*",
            "**/io/mazewall/orchestrator/RealGitHubClient*",
            "**/io/mazewall/orchestrator/RealJulesClient*",
            "**/io/mazewall/orchestrator/TelegramBot*",
            "**/io/mazewall/orchestrator/RealOrchestratorEnvironment*",
        )

    val coverageEnabled =
        providers
            .gradleProperty("mazewall.coverage")
            .map { it.equals("true", ignoreCase = true) }
            .orElse(
                providers.provider {
                    val isCi =
                        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
                            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
                    if (isCi) true else !FocusedTestTasks.allRequestedFocused(gradle.startParameter)
                },
            ).get()

    tasks.withType<Test>().configureEach {
        inputs.property("mazewallCoverageEnabled", coverageEnabled)
        extensions.findByType<JacocoTaskExtension>()?.let { jacocoTask ->
            jacocoTask.isEnabled = coverageEnabled
        }
        if (!coverageEnabled) {
            outputs.doNotCacheIf("JaCoCo coverage disabled for local test iteration") { true }
        }
    }

    val unitTest = tasks.named<Test>("test")
    val childExecutionDirectory = project.layout.buildDirectory.dir("jacoco/unit-children")
    val unitExecutionData =
        if (project.name == "profiler") {
            files(
                project.layout.buildDirectory.file("jacoco/test.exec"),
                project.layout.buildDirectory.file("jacoco/installedDistributionTest.exec"),
                fileTree(childExecutionDirectory) { include("*.exec") },
            )
        } else {
            files(
                project.layout.buildDirectory.file("jacoco/test.exec"),
                fileTree(childExecutionDirectory) { include("*.exec") },
            )
        }
    if (project.name == "enforcer" && coverageEnabled) {
        val agent = files(configurations.named("jacocoAgent"))
        unitTest.configure {
            inputs
                .files(agent)
                .withPropertyName("ownedChildJacocoAgent")
                .withPathSensitivity(PathSensitivity.NONE)
            outputs.dir(childExecutionDirectory).withPropertyName("ownedChildExecutionData")
            doFirst(PrepareOwnedChildCoverageAction(agent, childExecutionDirectory))
        }
    }

    val kernelExecutionData =
        fileTree(project.layout.buildDirectory.dir("jacoco")) {
            include("integrationTest.exec", "freshJvmTest.exec")
        }
    val combinedExecutionData =
        if (project.name == "platform" && rootProject.findProject(":enforcer") != null) {
            files(
                unitExecutionData,
                kernelExecutionData,
                fileTree(rootProject.layout.projectDirectory.dir("enforcer/build/jacoco")).include("test.exec", "integrationTest.exec", "freshJvmTest.exec"),
                fileTree(rootProject.layout.projectDirectory.dir("enforcer/build/jacoco/unit-children")).include("*.exec"),
            )
        } else {
            files(unitExecutionData, kernelExecutionData)
        }

    val mainSourceSet = extensions.getByType<SourceSetContainer>().named("main")
    val coveredClasses =
        mainSourceSet.map { main ->
            main.output.classesDirs.asFileTree.matching { exclude(jacocoExcludes) }
        }

    fun JacocoReport.configureClasses() {
        dependsOn(tasks.named("classes"))
        dependsOn(tasks.named("processResources"))
        additionalSourceDirs.setFrom(mainSourceSet.map { it.allSource.srcDirs })
        sourceDirectories.setFrom(mainSourceSet.map { it.allSource.srcDirs })
        classDirectories.setFrom(coveredClasses)
    }

    tasks.named<JacocoReport>("jacocoTestReport") {
        description = "Generates host-safe unit-test coverage only."
        dependsOn(unitTest)
        dependsOn(provider { tasks.names.filter { it == "installedDistributionTest" }.map { tasks.named(it) } })
        mustRunAfter(unitTest)
        mustRunAfter(provider { tasks.names.filter { it == "installedDistributionTest" }.map { tasks.named(it) } })
        executionData.setFrom(unitExecutionData)
        configureClasses()
    }

    val kernelLane = resolveKernelLane()
    val kernelTestTaskNames = provider {
        tasks.names.filter {
            it == "integrationTest" ||
                it == "freshJvmTest" ||
                (it == "confinedIntegrationTest" && kernelLane != "BASELINE")
        }
    }

    val jacocoKernelTestReport =
        tasks.register<JacocoReport>("jacocoKernelTestReport") {
            group = "verification"
            description = "Generates privileged kernel-test coverage only."
            dependsOn(kernelTestTaskNames.map { it.map(tasks::named) })
            executionData.setFrom(kernelExecutionData)
            configureClasses()
        }

    val jacocoCombinedReport =
        tasks.register<JacocoReport>("jacocoCombinedReport") {
            group = "verification"
            description = "Generates informational combined unit and kernel coverage."
            dependsOn(unitTest)
            dependsOn(
                tasks.withType<Test>().matching {
                    it.name == "integrationTest" || it.name == "freshJvmTest" || it.name == "installedDistributionTest"
                },
            )
            if (project.name == "platform" && rootProject.findProject(":enforcer") != null) {
                dependsOn(
                    ":enforcer:test",
                    ":enforcer:integrationTest",
                    ":enforcer:freshJvmTest",
                )
            }
            executionData.setFrom(combinedExecutionData)
            configureClasses()
        }

    val jacocoTestCoverageVerification =
        tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
            description = "Verifies host-safe unit-test coverage only."
            dependsOn(tasks.named("jacocoTestReport"))
            mustRunAfter(tasks.named("jacocoTestReport"))
            dependsOn(tasks.named("classes"))
            dependsOn(tasks.named("processResources"))
            executionData.setFrom(unitExecutionData)
            classDirectories.setFrom(coveredClasses)
            violationRules {
                when (project.name) {
                    "enforcer" ->
                        rule {
                            element = "BUNDLE"
                            limit {
                                counter = "INSTRUCTION"
                                value = "COVEREDRATIO"
                                minimum = "0.82".toBigDecimal()
                            }
                        }
                    "profiler" ->
                        rule {
                            element = "BUNDLE"
                            limit {
                                counter = "INSTRUCTION"
                                value = "COVEREDRATIO"
                                minimum = "0.70".toBigDecimal()
                            }
                        }
                    "platform" ->
                        rule {
                            element = "BUNDLE"
                            limit {
                                counter = "INSTRUCTION"
                                value = "COVEREDRATIO"
                                minimum = "0.65".toBigDecimal()
                            }
                        }
                }
            }
        }

    val jacocoKernelCoverageVerification =
        tasks.register<JacocoCoverageVerification>("jacocoKernelCoverageVerification") {
            group = "verification"
            description = "Verifies combined host and privileged-kernel coverage for native contracts."
            dependsOn(jacocoCombinedReport)
            mustRunAfter(jacocoCombinedReport)
            dependsOn(tasks.named("classes"))
            executionData.setFrom(combinedExecutionData)
            classDirectories.setFrom(coveredClasses)
            violationRules {
                when (project.name) {
                    "enforcer" ->
                        rule {
                            element = "BUNDLE"
                            limit {
                                counter = "INSTRUCTION"
                                value = "COVEREDRATIO"
                                minimum = "0.82".toBigDecimal()
                            }
                        }
                    "profiler" ->
                        rule {
                            element = "BUNDLE"
                            limit {
                                counter = "INSTRUCTION"
                                value = "COVEREDRATIO"
                                minimum = "0.68".toBigDecimal()
                            }
                        }
                    "platform" -> {
                        rule {
                            element = "CLASS"
                            includes = listOf("io.mazewall.platform.native.LinuxNative")
                            limit {
                                counter = "INSTRUCTION"
                                value = "COVEREDRATIO"
                                minimum = "0.78".toBigDecimal()
                            }
                        }
                        rule {
                            element = "CLASS"
                            includes =
                                listOf(
                                    "io.mazewall.ffi.Layouts",
                                    "io.mazewall.ffi.LayoutValidator",
                                    "io.mazewall.ffi.memory.SegmentPool",
                                    "io.mazewall.ffi.memory.NativeArena",
                                    "io.mazewall.ffi.internal.RealNativeFileSystem",
                                    "io.mazewall.ffi.internal.RealNativeProcess",
                                )
                            limit {
                                counter = "INSTRUCTION"
                                value = "COVEREDRATIO"
                                minimum = "0.70".toBigDecimal()
                            }
                        }
                    }
                }
            }
        }

    tasks.register("unitCheck") {
        group = "verification"
        description = "Runs host-safe unit tests and enforces unit-only coverage."
        dependsOn(unitTest, jacocoTestCoverageVerification)
    }
    tasks.register("kernelCheck") {
        group = "verification"
        description = "Runs privileged kernel and fresh-JVM integration tests."
        dependsOn(kernelTestTaskNames.map { it.map(tasks::named) })
        dependsOn(jacocoKernelTestReport, jacocoKernelCoverageVerification)
    }
    tasks.named("check") {
        dependsOn("unitCheck")
        dependsOn(
            tasks.withType<Test>().matching {
                !it.name.endsWith("Focused") &&
                    !(it.name == "confinedIntegrationTest" && kernelLane == "BASELINE") &&
                    it.name != "isolatedLauncherQualification" &&
                    it.name != "managedT4FixtureTest"
            },
        )
        dependsOn(jacocoCombinedReport, jacocoKernelCoverageVerification)
    }
}
