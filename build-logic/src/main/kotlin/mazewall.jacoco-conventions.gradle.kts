import dev.mazewall.build.JacocoCoveragePolicy
import dev.mazewall.build.PrepareOwnedChildCoverageAction
import dev.mazewall.build.resolveKernelLane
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

if (JacocoCoveragePolicy.isCoveredSubproject(project.path, isRootProject = project == rootProject)) {
    val coverageEnabled =
        JacocoCoveragePolicy.shouldEnableCoverage(
            explicitProperty = providers.gradleProperty("mazewall.coverage").orNull,
            isCiEnv = providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true),
            isGithubActionsEnv = providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true),
            requestedTaskNames = gradle.startParameter.taskNames,
        )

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
        if (JacocoCoveragePolicy.includesInstalledDistributionExec(project.name)) {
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
    if (JacocoCoveragePolicy.enablesOwnedChildAgent(project.name, coverageEnabled)) {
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

    val kernelLane = resolveKernelLane()
    val kernelExecIncludes = JacocoCoveragePolicy.kernelExecIncludes(kernelLane)
    val kernelExecutionData =
        fileTree(project.layout.buildDirectory.dir("jacoco")) {
            include(kernelExecIncludes)
        }
    val combinedExecutionData = files(unitExecutionData, kernelExecutionData)

    val mainSourceSet = extensions.getByType<SourceSetContainer>().named("main")
    val coveredClasses =
        mainSourceSet.map { main ->
            main.output.classesDirs.asFileTree
                .matching { exclude(JacocoCoveragePolicy.JACOCO_EXCLUDES) }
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

    val kernelTestTaskNames =
        provider {
            tasks.names.filter { JacocoCoveragePolicy.isKernelTestTask(it, kernelLane) }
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
                    JacocoCoveragePolicy.isCombinedCoverageTestTask(it.name, kernelLane)
                },
            )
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
                JacocoCoveragePolicy.unitFloor(project.path)?.let { minRatio ->
                    rule {
                        element = "BUNDLE"
                        limit {
                            counter = "INSTRUCTION"
                            value = "COVEREDRATIO"
                            minimum = minRatio
                        }
                    }
                }
                JacocoCoveragePolicy.unitBranchFloor(project.path)?.let { minRatio ->
                    rule {
                        element = "BUNDLE"
                        limit {
                            counter = "BRANCH"
                            value = "COVEREDRATIO"
                            minimum = minRatio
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
                JacocoCoveragePolicy.combinedFloor(project.path)?.let { minRatio ->
                    rule {
                        element = "BUNDLE"
                        limit {
                            counter = "INSTRUCTION"
                            value = "COVEREDRATIO"
                            minimum = minRatio
                        }
                    }
                }
                JacocoCoveragePolicy.combinedBranchFloor(project.path)?.let { minRatio ->
                    rule {
                        element = "BUNDLE"
                        limit {
                            counter = "BRANCH"
                            value = "COVEREDRATIO"
                            minimum = minRatio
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
        dependsOn(
            kernelTestTaskNames.map { names ->
                if (JacocoCoveragePolicy.shouldVerifyCombinedCoverageInKernelCheck(project.path, names)) {
                    listOf(jacocoKernelTestReport, jacocoKernelCoverageVerification)
                } else if (names.isNotEmpty()) {
                    listOf(jacocoKernelTestReport)
                } else {
                    emptyList()
                }
            },
        )
    }
    tasks.named("check") {
        dependsOn("unitCheck")
        dependsOn(
            tasks.withType<Test>().matching {
                JacocoCoveragePolicy.isCheckLifecycleTestTask(it.name, kernelLane)
            },
        )
        dependsOn(jacocoCombinedReport, jacocoKernelCoverageVerification)
    }
}
