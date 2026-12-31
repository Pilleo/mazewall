package dev.mazewall.sbob.gradle.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.gradle.SbobExtension
import dev.mazewall.sbob.gradle.XrayAggregateSbobTask
import dev.mazewall.sbob.gradle.XrayCompareSbobTask
import dev.mazewall.sbob.gradle.XrayDiffSbobTask
import dev.mazewall.sbob.gradle.XraySbobTask
import dev.mazewall.sbob.gradle.XraySpec
import org.gradle.api.Project
import org.gradle.api.attributes.Category
import org.gradle.api.attributes.Usage
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.FileSystemLocation
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.TaskProvider
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md
// @ref: docs/architecture/proposal-sbob-xray-diff.md

internal object SbobXrayPluginSupport {
    private const val TASK_GROUP = "verification"
    private const val COMPARE_CONFIGURATION_NAME = "sbobXrayCompare"
    private const val REPORT_ELEMENTS_CONFIGURATION_NAME = "sbobXrayReportElements"
    private const val AGGREGATE_CONFIGURATION_NAME = "sbobXrayAggregate"
    private const val REPORT_CATEGORY_NAME = "sbob-xray-report"
    private const val REPORT_USAGE_NAME = "sbob-xray-json"

    fun configureConventions(
        target: Project,
        xray: XraySpec,
    ) {
        xray.includeAnnotationProcessors.convention(false)
        xray.includeCompileClasspath.convention(false)
        xray.mavenRepositories.convention(emptyList())
        xray.resolveTransitiveGav.convention(true)
        xray.maxWitnessesPerCategory.convention(DependencyXrayOptions.DEFAULT_MAX_WITNESSES)
        xray.appPackages.convention(emptyList())
        xray.allowPartial.convention(false)
        xray.jsonReportFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-report.json"))
        xray.markdownReportFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-report.md"))
        xray.htmlReportFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-report.html"))
        xray.baselineFile.convention(target.layout.projectDirectory.file("sbob-xray-baseline.json"))
        xray.diffJsonFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-diff.json"))
        xray.diffMarkdownFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-diff.md"))
        xray.diffHtmlFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-diff.html"))
        xray.compareJsonFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-compare.json"))
        xray.compareMarkdownFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-compare.md"))
        xray.compareHtmlFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-compare.html"))
        xray.aggregateJsonFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-aggregate.json"))
        xray.aggregateMarkdownFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-aggregate.md"))
        xray.aggregateHtmlFile.convention(target.layout.buildDirectory.file("reports/sbob/xray/xray-aggregate.html"))
        xray.failOnEscalation.convention(false)
        xray.updateBaseline.convention(
            target.providers
                .gradleProperty("sbob.xray.updateBaseline")
                .map { raw -> parseStrictBooleanProperty(raw, "sbob.xray.updateBaseline") }
                .orElse(false),
        )
    }

    fun registerTasks(
        target: Project,
        ext: SbobExtension,
    ) {
        val projectName = target.name
        val isOffline = target.gradle.startParameter.isOffline
        val xray = ext.xray
        val scanTask = registerScanTask(target, projectName, isOffline, xray)
        registerDiffTask(target, projectName, xray)
        registerCompareTask(target, isOffline, xray)
        registerReportElementsConfiguration(target, scanTask)
        if (target == target.rootProject) {
            registerAggregateTask(target, projectName, xray)
        }
    }

    fun wireJavaClasspaths(
        target: Project,
        xray: XraySpec,
    ) {
        val runtimeElements = configurationElementsOrNull(target, "runtimeClasspath")
        val apElements = configurationElementsOrNull(target, "annotationProcessor")
        val compileElements = configurationElementsOrNull(target, "compileClasspath")
        val emptyElements = target.provider { emptySet<FileSystemLocation>() }
        val includeAp = xray.includeAnnotationProcessors.orElse(false)
        val includeCompile = xray.includeCompileClasspath.orElse(false)

        target.tasks.named("xraySbob", XraySbobTask::class.java).configure { task ->
            val explicit =
                anyPresent(
                    task.inputJar,
                    task.scanDir,
                    task.rootfsDir,
                    task.imageArchive,
                    task.ociLayoutDir,
                    task.gavCoordinate,
                )
            wireGatedConfigs(task.classpath, explicit, runtimeElements, apElements, compileElements, includeAp, includeCompile, emptyElements)
        }
        target.tasks.named("xrayDiffSbob", XrayDiffSbobTask::class.java).configure { task ->
            val explicit =
                anyPresent(
                    task.inputJar,
                    task.scanDir,
                    task.rootfsDir,
                    task.imageArchive,
                    task.ociLayoutDir,
                    task.candidateFile,
                )
            wireGatedConfigs(task.classpath, explicit, runtimeElements, apElements, compileElements, includeAp, includeCompile, emptyElements)
        }
    }

    private fun registerScanTask(
        target: Project,
        projectName: String,
        isOffline: Boolean,
        xray: XraySpec,
    ): TaskProvider<XraySbobTask> =
        target.tasks.register("xraySbob", XraySbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Runs offline Dependency X-Ray scanning and emits requested report formats."
            task.classpath.from(xray.classpath)
            task.subjectName.convention(projectName)
            task.inputJar.set(xray.inputJar)
            task.scanDir.set(xray.scanDir)
            task.rootfsDir.set(xray.rootfsDir)
            task.imageArchive.set(xray.imageArchive)
            task.ociLayoutDir.set(xray.ociLayoutDir)
            task.gavCoordinate.set(xray.gavCoordinate)
            task.mavenRepositories.set(xray.mavenRepositories)
            task.m2CacheDir.set(xray.m2CacheDir)
            task.resolveTransitiveGav.set(xray.resolveTransitiveGav)
            task.offlineMode.convention(isOffline)
            task.platform.set(xray.platform)
            task.imageTag.set(xray.imageTag)
            task.maxWitnessesPerCategory.set(xray.maxWitnessesPerCategory)
            task.targetJdkHome.set(xray.targetJdkHome)
            task.entryClass.set(xray.entryClass)
            task.appPackages.set(xray.appPackages)
            task.extraSinksFiles.from(xray.extraSinksFiles)
            task.allowPartial.set(xray.allowPartial)
            task.jsonReportFile.set(xray.jsonReportFile)
            task.markdownReportFile.set(xray.markdownReportFile)
            task.htmlReportFile.set(xray.htmlReportFile)
            task.sarifReportFile.set(xray.sarifReportFile)
            task.textReportFile.set(xray.textReportFile)
        }

    private fun registerDiffTask(
        target: Project,
        projectName: String,
        xray: XraySpec,
    ) {
        target.tasks.register("xrayDiffSbob", XrayDiffSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Diffs an X-Ray candidate against a baseline lockfile with optional baseline updates."
            task.classpath.from(xray.classpath)
            task.subjectName.convention(projectName)
            task.inputJar.set(xray.inputJar)
            task.scanDir.set(xray.scanDir)
            task.rootfsDir.set(xray.rootfsDir)
            task.imageArchive.set(xray.imageArchive)
            task.ociLayoutDir.set(xray.ociLayoutDir)
            task.candidateFile.set(xray.candidateFile)
            task.baselineFile.set(xray.baselineFile)
            task.baselineTargetPath.set(task.baselineFile.map { file -> file.asFile.absolutePath })
            task.platform.set(xray.platform)
            task.imageTag.set(xray.imageTag)
            task.maxWitnessesPerCategory.set(xray.maxWitnessesPerCategory)
            task.targetJdkHome.set(xray.targetJdkHome)
            task.entryClass.set(xray.entryClass)
            task.appPackages.set(xray.appPackages)
            task.policyFile.set(xray.policyFile)
            task.extraSinksFiles.from(xray.extraSinksFiles)
            task.allowPartial.set(xray.allowPartial)
            task.failOnEscalation.set(xray.failOnEscalation)
            task.updateBaseline.set(xray.updateBaseline)
            task.writeCandidateFile.set(xray.writeCandidateFile)
            task.diffJsonFile.set(xray.diffJsonFile)
            task.diffMarkdownFile.set(xray.diffMarkdownFile)
            task.diffHtmlFile.set(xray.diffHtmlFile)
            task.diffSarifFile.set(xray.diffSarifFile)
            task.diffTextFile.set(xray.diffTextFile)
            task.githubSummaryFile.set(xray.githubSummaryFile)
        }
    }

    private fun registerCompareTask(
        target: Project,
        isOffline: Boolean,
        xray: XraySpec,
    ) {
        val compareConfig =
            target.configurations.create(COMPARE_CONFIGURATION_NAME) { cfg ->
                cfg.isCanBeConsumed = false
                cfg.isCanBeResolved = true
                cfg.resolutionStrategy.deactivateDependencyLocking()
            }
        target.tasks.register("xrayCompareSbob", XrayCompareSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Compares two or more candidate JARs, X-Ray JSON reports, or Maven GAV coordinates side by side."
            task.candidateJars.from(compareConfig.elements)
            task.gavCoordinates.convention(emptyList())
            task.mavenRepositories.set(xray.mavenRepositories)
            task.m2CacheDir.set(xray.m2CacheDir)
            task.resolveTransitiveGav.set(xray.resolveTransitiveGav)
            task.offlineMode.convention(isOffline)
            task.maxWitnessesPerCategory.set(xray.maxWitnessesPerCategory)
            task.targetJdkHome.set(xray.targetJdkHome)
            task.extraSinksFiles.from(xray.extraSinksFiles)
            task.allowPartial.set(xray.allowPartial)
            task.compareJsonFile.set(xray.compareJsonFile)
            task.compareMarkdownFile.set(xray.compareMarkdownFile)
            task.compareHtmlFile.set(xray.compareHtmlFile)
            task.compareTextFile.set(xray.compareTextFile)
        }
    }

    private fun registerReportElementsConfiguration(
        target: Project,
        scanTask: TaskProvider<XraySbobTask>,
    ) {
        val reportCategory = target.objects.named(Category::class.java, REPORT_CATEGORY_NAME)
        val reportUsage = target.objects.named(Usage::class.java, REPORT_USAGE_NAME)
        target.configurations.create(REPORT_ELEMENTS_CONFIGURATION_NAME) { cfg ->
            cfg.isCanBeConsumed = true
            cfg.isCanBeResolved = false
            cfg.attributes { attrs ->
                attrs.attribute(Category.CATEGORY_ATTRIBUTE, reportCategory)
                attrs.attribute(Usage.USAGE_ATTRIBUTE, reportUsage)
            }
            cfg.outgoing.artifact(scanTask.flatMap { task -> task.jsonReportFile })
        }
    }

    private fun registerAggregateTask(
        target: Project,
        projectName: String,
        xray: XraySpec,
    ) {
        val reportCategory = target.objects.named(Category::class.java, REPORT_CATEGORY_NAME)
        val reportUsage = target.objects.named(Usage::class.java, REPORT_USAGE_NAME)
        val aggregateConfig =
            target.configurations.create(AGGREGATE_CONFIGURATION_NAME) { cfg ->
                cfg.isCanBeConsumed = false
                cfg.isCanBeResolved = true
                cfg.isTransitive = false
                cfg.resolutionStrategy.deactivateDependencyLocking()
                cfg.attributes { attrs ->
                    attrs.attribute(Category.CATEGORY_ATTRIBUTE, reportCategory)
                    attrs.attribute(Usage.USAGE_ATTRIBUTE, reportUsage)
                }
            }
        target.tasks.register("xrayAggregate", XrayAggregateSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Aggregates subproject X-Ray JSON reports into a single combined report."
            task.subjectName.convention(projectName)
            task.maxWitnessesPerCategory.set(xray.maxWitnessesPerCategory)
            task.allowPartial.set(xray.allowPartial)
            task.aggregateJsonFile.set(xray.aggregateJsonFile)
            task.aggregateMarkdownFile.set(xray.aggregateMarkdownFile)
            task.aggregateHtmlFile.set(xray.aggregateHtmlFile)
            task.aggregateTextFile.set(xray.aggregateTextFile)
            task.reportFiles.from(aggregateConfig.elements)
            target.subprojects { sub ->
                sub.plugins.withId("dev.mazewall.sbob") { _ ->
                    task.reportFiles.from(
                        sub.tasks
                            .named("xraySbob", XraySbobTask::class.java)
                            .flatMap { subTask -> subTask.jsonReportFile },
                    )
                }
            }
        }
    }

    private fun parseStrictBooleanProperty(
        raw: String,
        propertyName: String,
    ): Boolean =
        when (raw.trim().lowercase(Locale.ROOT)) {
            "true" -> true
            "false" -> false
            else ->
                throw IllegalArgumentException(
                    "Invalid boolean value '$raw' for Gradle property '$propertyName'; expected true or false",
                )
        }

    private fun configurationElementsOrNull(
        target: Project,
        configurationName: String,
    ): Provider<Set<FileSystemLocation>>? =
        if (target.configurations.names.contains(configurationName)) {
            target.configurations.named(configurationName).flatMap { cfg -> cfg.elements }
        } else {
            null
        }

    private fun wireGatedConfigs(
        classpath: ConfigurableFileCollection,
        hasExplicitInput: Provider<Boolean>,
        runtimeElements: Provider<Set<FileSystemLocation>>?,
        apElements: Provider<Set<FileSystemLocation>>?,
        compileElements: Provider<Set<FileSystemLocation>>?,
        includeAp: Provider<Boolean>,
        includeCompile: Provider<Boolean>,
        emptyElements: Provider<Set<FileSystemLocation>>,
    ) {
        runtimeElements?.let { elements ->
            classpath.from(hasExplicitInput.flatMap { explicit -> if (explicit) emptyElements else elements })
        }
        wireOptionalGatedConfig(classpath, hasExplicitInput, includeAp, apElements, emptyElements)
        wireOptionalGatedConfig(classpath, hasExplicitInput, includeCompile, compileElements, emptyElements)
    }

    private fun wireOptionalGatedConfig(
        classpath: ConfigurableFileCollection,
        hasExplicitInput: Provider<Boolean>,
        toggle: Provider<Boolean>,
        elements: Provider<Set<FileSystemLocation>>?,
        emptyElements: Provider<Set<FileSystemLocation>>,
    ) {
        val configElements = elements ?: return
        val active = hasExplicitInput.zip(toggle) { explicit, enabled -> !explicit && enabled }
        classpath.from(active.flatMap { enabled -> if (enabled) configElements else emptyElements })
    }

    private fun anyPresent(vararg providers: Provider<*>): Provider<Boolean> =
        providers.fold(providers.first().map { true }.orElse(false)) { acc, next ->
            acc.zip(next.map { true }.orElse(false)) { a, b -> a || b }
        }
}
