import io.mazewall.build.BuildPolicy
import io.mazewall.build.DetektWarningRatchetAction
import io.mazewall.build.JacocoCoveragePolicy
import io.mazewall.build.PackageTopologyPolicy
import io.mazewall.build.ShrinkDetektWarningInventoriesAction
import io.mazewall.build.ShrinkTestReflectionRatchet
import io.mazewall.build.SupportedApiSurfacePolicy
import io.mazewall.build.TestReflectionRatchetPolicy
import io.mazewall.build.ValidateBacklogAction
import io.mazewall.build.VerifyDependencyState
import io.mazewall.build.VerifyJpmsModules
import io.mazewall.build.VerifyPackageTopology
import io.mazewall.build.VerifySupportedApiSurface
import io.mazewall.build.VerifyTestReflectionRatchet
import io.mazewall.build.WriteStampAction
import io.mazewall.build.resolveKernelLane
import org.gradle.api.Project
import org.gradle.api.plugins.ExtensionAware
import org.gradle.api.specs.Specs
import org.gradle.api.tasks.Copy
import org.gradle.api.tasks.Delete
import org.gradle.api.tasks.Exec
import org.gradle.api.tasks.PathSensitivity
import org.gradle.kotlin.dsl.extra
import org.gradle.testing.jacoco.tasks.JacocoCoverageVerification
import org.gradle.testing.jacoco.tasks.JacocoReport
import java.io.File

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.consumer-verification")
    base
}

// JitPack Shim: Satisfy JitPack's broken 'listDeps' task by injecting configurations.
tasks.matching { it.name == "listDeps" }.configureEach {
    (this as? ExtensionAware)?.extra?.set("configurations", project.configurations)
}

fun Project.isDemoOrAggregate(): Boolean = path == ":demos" || path.startsWith(":demos:")

tasks.register("format") {
    group = "formatting"
    description = "Formats Kotlin sources and Gradle scripts with ktlint"
    dependsOn(":ktlintFormat")
    dependsOn(
        provider {
            subprojects.flatMap { child ->
                child.tasks.names
                    .filter { it == "ktlintFormat" }
                    .map { child.tasks.named(it) }
            }
        },
    )
}

tasks.register("unitCheck") {
    group = "verification"
    description = "Runs host-safe tests, coverage, lint, and static analysis for participating sources."
    dependsOn(
        provider {
            tasks.names
                .filter {
                    it in
                        setOf(
                            "test",
                            "ktlintCheck",
                            "detektMain",
                            "detektTest",
                            "detektWarningRatchet",
                            "validateBacklog",
                            "validateDocRefs",
                            "verifySupportedApiSurface",
                            "verifyPackageTopology",
                            "verifyTestReflectionRatchet",
                            "verifyJpmsModules",
                        )
                }.map(tasks::named)
        },
    )
    dependsOn(
        provider {
            listOfNotNull(
                findProject(":detekt-rules")?.tasks?.named("test"),
                findProject(":detekt-rules")?.tasks?.named("ktlintCheck"),
            ) +
                subprojects
                    .filterNot { it.isDemoOrAggregate() || it.path == ":detekt-rules" }
                    .flatMap { child ->
                        child.tasks.names
                            .filter {
                                it in
                                    setOf(
                                        "unitCheck",
                                        "ktlintCheck",
                                        "detektMain",
                                        "detektTooling",
                                        "detektTriage",
                                        "detektProfileDiagnostics",
                                        "checkKotlinAbi",
                                    ) ||
                                    (
                                        it in
                                            setOf(
                                                "detektTest",
                                                "detektIntegrationTest",
                                                "detektFreshJvmTest",
                                                "detektConfinedIntegrationTest",
                                            ) &&
                                            child.path in
                                            setOf(
                                                ":platform",
                                                ":enforcer",
                                                ":profiler",
                                                ":portals:runtime",
                                                ":portals:codegen",
                                                ":portals:worker",
                                                ":sbob:schema",
                                                ":sbob:core",
                                                ":sbob:graalvm-feature",
                                                ":sbob:cli",
                                                ":sbob:gradle-plugin",
                                                ":sbob:runtime",
                                                ":sbob:agent",
                                                ":sbob:spring-boot",
                                            )
                                    )
                            }.map { child.tasks.named(it) }
                    }
        },
    )
}

tasks.register("kernelCheck") {
    group = "verification"
    description = "Runs every module's privileged kernel-quality gate."
    dependsOn(
        provider {
            subprojects
                .filterNot { it.isDemoOrAggregate() || it.path == ":detekt-rules" }
                .flatMap { child ->
                    child.tasks.names
                        .filter { it == "kernelCheck" }
                        .map { child.tasks.named(it) }
                }
        },
    )
}

val verifyGradleReproducibility =
    tasks.register<VerifyDependencyState>("verifyGradleReproducibility") {
        group = "verification"
        description = "Verifies that dependency locks and checksum metadata are checked in."
        verificationMetadata.set(layout.projectDirectory.file("gradle/verification-metadata.xml"))
        buildLogicVerificationMetadata.set(layout.projectDirectory.file("build-logic/gradle/verification-metadata.xml"))
        ciToolsVerificationMetadata.set(layout.projectDirectory.file("tools/ci/gradle/verification-metadata.xml"))
        val springLockfiles =
            listOf(
                "integrations/spring/mazewall-spring-boot/gradle.lockfile",
                "integrations/spring/mazewall-spring-boot-starter/gradle.lockfile",
            ).map(layout.projectDirectory::file)
        val expectedLockfiles =
            listOf(
                "gradle.lockfile",
                "settings-gradle.lockfile",
                "build-logic/gradle.lockfile",
                "build-logic/settings-gradle.lockfile",
                "tools/ci/gradle.lockfile",
                "tools/ci/settings-gradle.lockfile",
                "platform/gradle.lockfile",
                "detekt-rules/gradle.lockfile",
                "enforcer/gradle.lockfile",
                "profiler/gradle.lockfile",
                "profiler-tier-e/gradle.lockfile",
                "portals/gradle.lockfile",
                "portals/runtime/gradle.lockfile",
                "portals/codegen/gradle.lockfile",
                "portals/worker/gradle.lockfile",
                "test-support/containers/gradle.lockfile",
                "test-support/shared/gradle.lockfile",
                "test-support/native-fixtures/gradle.lockfile",
                "test-support/enforcer-fixtures/gradle.lockfile",
                "demos/cli-demo/gradle.lockfile",
                "demos/agent-sandbox-demo/gradle.lockfile",
                "demos/sbob-demo/gradle.lockfile",
                "demos/vulnerable-web-app/gradle.lockfile",
                "sbob/annotations/gradle.lockfile",
                "sbob/schema/gradle.lockfile",
                "sbob/core/gradle.lockfile",
                "sbob/graalvm-feature/gradle.lockfile",
                "sbob/cli/gradle.lockfile",
                "sbob/gradle-plugin/gradle.lockfile",
                "sbob/runtime/gradle.lockfile",
                "sbob/agent/gradle.lockfile",
                "sbob/spring-boot/gradle.lockfile",
            ).map(layout.projectDirectory::file) + springLockfiles.filter { it.asFile.isFile }
        lockfiles.from(expectedLockfiles)
        libraryLockfiles.from(
            listOf(
                "platform/gradle.lockfile",
                "enforcer/gradle.lockfile",
                "profiler/gradle.lockfile",
                "portals/runtime/gradle.lockfile",
                "portals/codegen/gradle.lockfile",
                "portals/worker/gradle.lockfile",
                "sbob/annotations/gradle.lockfile",
                "sbob/schema/gradle.lockfile",
                "sbob/core/gradle.lockfile",
                "sbob/graalvm-feature/gradle.lockfile",
                "sbob/cli/gradle.lockfile",
                "sbob/gradle-plugin/gradle.lockfile",
                "sbob/runtime/gradle.lockfile",
                "sbob/agent/gradle.lockfile",
                "sbob/spring-boot/gradle.lockfile",
            ).map(layout.projectDirectory::file) + springLockfiles,
        )
        stampFile.set(layout.buildDirectory.file("verification-stamps/gradle-reproducibility.stamp"))
    }

tasks.register("mergeCheck") {
    group = "verification"
    description = "Runs the complete host and privileged-kernel merge gate."
    dependsOn(tasks.named("check"), tasks.named("unitCheck"), tasks.named("kernelCheck"), verifyGradleReproducibility)
}

tasks.named("build") {
    dependsOn(tasks.named("mergeCheck"))
}

val gitHooksDir: File by lazy {
    val dotGit = rootDir.resolve(".git")
    if (dotGit.isDirectory) {
        dotGit.resolve("hooks")
    } else {
        val worktreeGitDir =
            File(
                dotGit
                    .readText()
                    .trim()
                    .removePrefix("gitdir:")
                    .trim(),
            )
        val commonDirRef = worktreeGitDir.resolve("commondir").readText().trim()
        val commonDir =
            if (File(commonDirRef).isAbsolute) {
                File(commonDirRef)
            } else {
                worktreeGitDir.resolve(commonDirRef).canonicalFile
            }
        commonDir.resolve("hooks")
    }
}

tasks.register<Copy>("installGitHooks") {
    group = "git"
    description = "Installs the pre-commit audit and verification hook"
    from("$rootDir/scripts/hooks/pre-commit") {
        rename { "pre-commit" }
    }
    into(gitHooksDir)
    val hookFile = gitHooksDir.resolve("pre-commit")
    doLast {
        hookFile.setExecutable(true)
    }
}

data class DetektInventoryTarget(
    val inventoryName: String,
    val modulePath: String,
    val detektTask: String,
    val reportRelativePath: String,
)

fun DetektInventoryTarget.taskPath(): String = if (modulePath == ":") ":$detektTask" else "$modulePath:$detektTask"

fun DetektInventoryTarget.targetProject(root: Project): Project = if (modulePath == ":") root else root.project(modulePath)

val detektWarningTargets =
    listOf(
        DetektInventoryTarget("enforcer", ":enforcer", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("platform", ":platform", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("portals-codegen", ":portals:codegen", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("portals-worker", ":portals:worker", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("portals-runtime", ":portals:runtime", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("profiler", ":profiler", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("profiler-tooling", ":profiler", "detektTooling", "reports/detekt/tooling.xml"),
        DetektInventoryTarget("profiler-triage", ":profiler", "detektTriage", "reports/detekt/triage.xml"),
        DetektInventoryTarget(
            "portals-worker-profile-diagnostics",
            ":portals:worker",
            "detektProfileDiagnostics",
            "reports/detekt/profileDiagnostics.xml",
        ),
        DetektInventoryTarget("tests-root", ":", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-enforcer", ":enforcer", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-enforcer-integration", ":enforcer", "detektIntegrationTest", "reports/detekt/integrationTest.xml"),
        DetektInventoryTarget("tests-enforcer-fresh-jvm", ":enforcer", "detektFreshJvmTest", "reports/detekt/freshJvmTest.xml"),
        DetektInventoryTarget(
            "tests-enforcer-confined-integration",
            ":enforcer",
            "detektConfinedIntegrationTest",
            "reports/detekt/confinedIntegrationTest.xml",
        ),
        DetektInventoryTarget("tests-platform", ":platform", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-platform-integration", ":platform", "detektIntegrationTest", "reports/detekt/integrationTest.xml"),
        DetektInventoryTarget("tests-portals-codegen", ":portals:codegen", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-portals-runtime", ":portals:runtime", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget(
            "tests-portals-runtime-integration",
            ":portals:runtime",
            "detektIntegrationTest",
            "reports/detekt/integrationTest.xml",
        ),
        DetektInventoryTarget("tests-portals-worker", ":portals:worker", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget(
            "tests-portals-worker-integration",
            ":portals:worker",
            "detektIntegrationTest",
            "reports/detekt/integrationTest.xml",
        ),
        DetektInventoryTarget("tests-profiler", ":profiler", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-profiler-integration", ":profiler", "detektIntegrationTest", "reports/detekt/integrationTest.xml"),
        DetektInventoryTarget("tests-profiler-fresh-jvm", ":profiler", "detektFreshJvmTest", "reports/detekt/freshJvmTest.xml"),
        DetektInventoryTarget("sbob-schema", ":sbob:schema", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("sbob-core", ":sbob:core", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("sbob-graalvm-feature", ":sbob:graalvm-feature", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("sbob-cli", ":sbob:cli", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("sbob-gradle-plugin", ":sbob:gradle-plugin", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("sbob-runtime", ":sbob:runtime", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("sbob-agent", ":sbob:agent", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("sbob-spring-boot", ":sbob:spring-boot", "detektMain", "reports/detekt/main.xml"),
        DetektInventoryTarget("tests-sbob-schema", ":sbob:schema", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-sbob-core", ":sbob:core", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-sbob-graalvm-feature", ":sbob:graalvm-feature", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-sbob-cli", ":sbob:cli", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-sbob-gradle-plugin", ":sbob:gradle-plugin", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-sbob-runtime", ":sbob:runtime", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget("tests-sbob-agent", ":sbob:agent", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget(
            "tests-sbob-agent-integration",
            ":sbob:agent",
            "detektIntegrationTest",
            "reports/detekt/integrationTest.xml",
        ),
        DetektInventoryTarget("tests-sbob-spring-boot", ":sbob:spring-boot", "detektTest", "reports/detekt/test.xml"),
        DetektInventoryTarget(
            "tests-sbob-spring-boot-integration",
            ":sbob:spring-boot",
            "detektIntegrationTest",
            "reports/detekt/integrationTest.xml",
        ),
    )

val detektWarningReports =
    detektWarningTargets.associate { target ->
        target.inventoryName to
            target
                .targetProject(rootProject)
                .layout.buildDirectory
                .file(target.reportRelativePath)
                .get()
                .asFile
    }
val detektWarningInventories =
    detektWarningTargets.associate { target ->
        target.inventoryName to file("config/detekt/warnings/${target.inventoryName}.txt")
    }

val detektWarningRatchet =
    tasks.register("detektWarningRatchet") {
        group = "verification"
        description = "Fails when a module adds Detekt warnings or leaves stale inventory entries"
        dependsOn(detektWarningTargets.map(DetektInventoryTarget::taskPath))
        val stamp = layout.buildDirectory.file("verification-stamps/detekt-warning-ratchet.stamp")
        inputs.files(detektWarningReports.values).withPropertyName("detektReports").withPathSensitivity(PathSensitivity.RELATIVE)
        inputs.files(detektWarningInventories.values).withPropertyName("detektInventories").withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(stamp)
        outputs.cacheIf(Specs.SATISFIES_ALL)
        doLast(DetektWarningRatchetAction(detektWarningReports, detektWarningInventories))
        doLast(WriteStampAction(stamp.get().asFile))
    }

tasks.register("shrinkDetektWarningInventories") {
    group = "verification"
    description = "Removes stale entries from Detekt warning inventories without accepting new warnings"
    dependsOn(detektWarningTargets.map(DetektInventoryTarget::taskPath))
    doLast(ShrinkDetektWarningInventoriesAction(detektWarningReports, detektWarningInventories))
}

val verifySupportedApiSurface =
    tasks.register<VerifySupportedApiSurface>("verifySupportedApiSurface") {
        group = "verification"
        description = "Rejects implementation packages and types from published Kotlin ABI snapshots"
        dependsOn(
            ":platform:checkKotlinAbi",
            ":enforcer:checkKotlinAbi",
            ":profiler:checkKotlinAbi",
            ":sbob:schema:checkKotlinAbi",
            ":sbob:core:checkKotlinAbi",
            ":sbob:graalvm-feature:checkKotlinAbi",
            ":sbob:cli:checkKotlinAbi",
            ":sbob:gradle-plugin:checkKotlinAbi",
            ":sbob:runtime:checkKotlinAbi",
            ":sbob:agent:checkKotlinAbi",
            ":sbob:spring-boot:checkKotlinAbi",
        )
        dependsOn(SupportedApiSurfacePolicy.PORTAL_ARTIFACTS.map { ":portals:$it:checkKotlinAbi" })
        val snapshotRelPaths = SupportedApiSurfacePolicy.MODULE_FORBIDDEN_SYMBOLS.keys.toList()
        platformSnapshot.set(layout.projectDirectory.file(SupportedApiSurfacePolicy.PLATFORM_SNAPSHOT_RELATIVE_PATH))
        moduleSnapshots.from(snapshotRelPaths.map(layout.projectDirectory::file))
        moduleSnapshotRelativePaths.set(snapshotRelPaths)
        repositoryRoot.set(layout.projectDirectory)
        stampFile.set(layout.buildDirectory.file("verification-stamps/supported-api-surface.stamp"))
    }

val verifyPackageTopology =
    tasks.register<VerifyPackageTopology>("verifyPackageTopology") {
        group = "verification"
        description = "Rejects retired flat packages, split packages across published modules, and Java keywords"
        val moduleRoots = PackageTopologyPolicy.PUBLISHED_MODULE_ROOTS
        productionSourceRoots.from(moduleRoots.values.flatten().map(layout.projectDirectory::dir))
        moduleRelativeRoots.set(moduleRoots)
        repositoryRoot.set(layout.projectDirectory)
        stampFile.set(layout.buildDirectory.file("verification-stamps/package-topology.stamp"))
    }

val verifyTestReflectionRatchet =
    tasks.register<VerifyTestReflectionRatchet>("verifyTestReflectionRatchet") {
        group = "verification"
        description = "Rejects unallowlisted/increased reflection usages and stale allowlist entries in core tests"
        val roots = TestReflectionRatchetPolicy.CORE_TEST_ROOTS
        testSourceRoots.from(roots.map(layout.projectDirectory::dir))
        testRelativeRoots.set(roots)
        allowlistFile.set(layout.projectDirectory.file(TestReflectionRatchetPolicy.ALLOWLIST_RELATIVE_PATH))
        repositoryRoot.set(layout.projectDirectory)
        stampFile.set(layout.buildDirectory.file("verification-stamps/test-reflection-ratchet.stamp"))
    }

tasks.register<ShrinkTestReflectionRatchet>("shrinkTestReflectionRatchet") {
    group = "verification"
    description = "Shrinks config/detekt/test-reflection-allowlist.txt after cleaning up reflection sites"
    testRelativeRoots.set(TestReflectionRatchetPolicy.CORE_TEST_ROOTS)
    allowlistFile.set(layout.projectDirectory.file(TestReflectionRatchetPolicy.ALLOWLIST_RELATIVE_PATH))
    repositoryRoot.set(layout.projectDirectory)
}

val coreJpmsModulePaths = setOf(":platform", ":sbob:schema", ":enforcer", ":profiler", ":portals:runtime", ":portals:worker")
val sbobJpmsModulePaths = setOf(":sbob:annotations", ":sbob:core", ":sbob:runtime", ":sbob:agent")
val sbobJpmsModules =
    configurations.create("sbobJpmsModules") {
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
        resolutionStrategy.deactivateDependencyLocking()
        attributes.attribute(
            org.gradle.api.attributes.Usage.USAGE_ATTRIBUTE,
            objects.named(org.gradle.api.attributes.Usage::class.java, org.gradle.api.attributes.Usage.JAVA_RUNTIME),
        )
        attributes.attribute(
            org.gradle.api.attributes.LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE,
            objects.named(org.gradle.api.attributes.LibraryElements::class.java, org.gradle.api.attributes.LibraryElements.JAR),
        )
    }
for (path in sbobJpmsModulePaths) {
    if (findProject(path) != null) {
        dependencies.add(sbobJpmsModules.name, dependencies.project(path))
    }
}
val verifyJpmsModules =
    tasks.register<VerifyJpmsModules>("verifyJpmsModules") {
        group = "verification"
        description = "Verifies JPMS module-info descriptors, exports, and modular JDK 25 consumer resolution"
        val runtimeConfig = configurations.getByName("testRuntimeClasspath")
        val jarElement = objects.named(org.gradle.api.attributes.LibraryElements::class.java, org.gradle.api.attributes.LibraryElements.JAR)
        libraryJars.from(
            runtimeConfig.incoming
                .artifactView {
                    attributes.attribute(org.gradle.api.attributes.LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, jarElement)
                    componentFilter { id ->
                        id is org.gradle.api.artifacts.component.ProjectComponentIdentifier &&
                            id.projectPath in coreJpmsModulePaths
                    }
                }.files,
        )
        libraryJars.from(sbobJpmsModules)
        runtimeDependencies.from(
            runtimeConfig.incoming
                .artifactView {
                    attributes.attribute(org.gradle.api.attributes.LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, jarElement)
                    componentFilter { id ->
                        (id is org.gradle.api.artifacts.component.ProjectComponentIdentifier && id.projectPath in coreJpmsModulePaths) ||
                            (
                                id is org.gradle.api.artifacts.component.ModuleComponentIdentifier &&
                                    id.group in setOf("org.jetbrains.kotlin", "org.jetbrains.kotlinx", "org.jetbrains", "org.snakeyaml")
                            )
                    }
                }.files,
        )
        runtimeDependencies.from(sbobJpmsModules)
        expectedPublicExports.set(
            mapOf(
                "io.mazewall.platform" to
                    setOf(
                        "io.mazewall.platform.fd",
                        "io.mazewall.platform.lifecycle",
                        "io.mazewall.platform.process",
                        "io.mazewall.platform.syscall",
                    ),
                "io.mazewall.enforcer" to
                    setOf(
                        "io.mazewall.enforcer",
                        "io.mazewall.enforcer.api",
                        "io.mazewall.enforcer.api.execution",
                        "io.mazewall.enforcer.diagnostics",
                        "io.mazewall.sbob",
                    ),
                "io.mazewall.profiler" to
                    setOf(
                        "io.mazewall.profiler.api",
                    ),
                "io.mazewall.portal.runtime" to setOf("io.mazewall.portal"),
                "io.mazewall.portal.worker" to setOf("io.mazewall.portal.worker"),
                "io.mazewall.sbob.annotations" to setOf("io.mazewall.sbob.annotations"),
                "io.mazewall.sbob.schema" to setOf("io.mazewall.sbob.schema"),
                "io.mazewall.sbob.core" to setOf("io.mazewall.sbob.core"),
                "io.mazewall.sbob.runtime" to setOf("io.mazewall.sbob.runtime"),
                "io.mazewall.sbob.agent" to setOf("io.mazewall.sbob.agent"),
            ),
        )
        val launcher =
            javaToolchains.launcherFor {
                languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
            }
        javaVersion.set(
            launcher.map {
                it.metadata.languageVersion
                    .asInt()
                    .toString()
            },
        )
        javaHome.set(launcher.map { it.metadata.installationPath.asFile.absolutePath })
        workDir.set(layout.buildDirectory.dir("jpms-verification"))
        stampFile.set(layout.buildDirectory.file("verification-stamps/jpms-modules.stamp"))
    }

val validateBacklog =
    tasks.register("validateBacklog") {
        group = "verification"
        description = "Validates hot-only backlog issues (open/blocked frontmatter, unique IDs, no retired indexes)"
        val backlogDir = layout.projectDirectory.dir("docs/internals/backlog").asFile
        val issues = fileTree(layout.projectDirectory.dir("docs/internals/backlog"))
        val stamp = layout.buildDirectory.file("verification-stamps/validate-backlog.stamp")
        inputs.files(issues).withPropertyName("backlogEntries").withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(stamp)
        outputs.cacheIf(Specs.SATISFIES_ALL)
        doLast(ValidateBacklogAction(backlogDir))
        doLast(WriteStampAction(stamp.get().asFile))
    }

val validateDocRefs =
    tasks.register("validateDocRefs") {
        group = "verification"
        description = "Validates repository-relative // @ref: doc pointers without capturing Project"
        val repoRoot = layout.projectDirectory.asFile
        val sourceRootNames =
            listOf(
                "platform/src",
                "enforcer/src",
                "profiler/src",
                "profiler-tier-e/src",
                "portals/runtime/src",
                "portals/codegen/src",
                "portals/worker/src",
                "sbob/annotations/src",
                "sbob/schema/src",
                "sbob/core/src",
                "sbob/graalvm-feature/src",
                "sbob/cli/src",
                "sbob/gradle-plugin/src",
                "sbob/runtime/src",
                "sbob/agent/src",
                "sbob/spring-boot/src",
                "integrations/spring",
                "demos",
            )
        val sourceRoots = sourceRootNames.map { layout.projectDirectory.dir(it).asFile }
        val sourceInputs =
            sourceRootNames.map { rootName ->
                fileTree(layout.projectDirectory.dir(rootName)) {
                    exclude("**/build/**", "**/.gradle/**")
                    include("**/*.kt", "**/*.java", "**/*.c", "**/*.h", "**/*.cpp", "**/*.hpp", "**/*.go")
                }
            }
        val docInputs =
            listOf("docs/architecture", "docs/decisions", "docs/internals/research").map { dirName ->
                fileTree(layout.projectDirectory.dir(dirName)) {
                    include("**/*.md")
                }
            }
        val stamp = layout.buildDirectory.file("verification-stamps/validate-doc-refs.stamp")
        inputs.files(sourceInputs, docInputs).withPropertyName("docRefSourcesAndTargets").withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(stamp)
        outputs.cacheIf(Specs.SATISFIES_ALL)
        doLast(io.mazewall.build.ValidateDocRefsAction(repoRoot, sourceRoots))
        doLast(WriteStampAction(stamp.get().asFile))
    }

val refactorFirstVersion = "0.10.0"
val refactorFirstSourceRoots =
    listOf(
        "platform/src/main",
        "enforcer/src/main",
        "profiler/src/main",
        "portals/runtime/src/main",
        "portals/codegen/src/main",
        "portals/worker/src/main",
    )
val refactorFirstRunner = layout.projectDirectory.file("scripts/refactor_first.sh")
val refactorFirstOutput = layout.buildDirectory.file("reports/refactorFirst/refactor-first-report.html")
val refactorFirstCommit =
    providers
        .exec {
            workingDir(rootDir)
            commandLine("git", "rev-parse", "HEAD")
        }.standardOutput.asText
        .map(String::trim)

val refactorFirstPreflight =
    tasks.register<Exec>("refactorFirstPreflight") {
        group = "verification"
        description = "Checks prerequisites and requires committed production sources for RefactorFirst"
        outputs.upToDateWhen { false }
        commandLine(refactorFirstRunner.asFile.absolutePath, "--check")
    }

tasks.register<Exec>("refactorFirstReport") {
    group = "verification"
    description = "Generates an isolated RefactorFirst HTML report for committed production sources"
    dependsOn(refactorFirstPreflight)
    inputs.file(refactorFirstRunner)
    inputs.property("refactorFirstVersion", refactorFirstVersion)
    inputs.property("sourceRoots", refactorFirstSourceRoots)
    inputs.property("commit", refactorFirstCommit)
    outputs.file(refactorFirstOutput)
    commandLine(
        refactorFirstRunner.asFile.absolutePath,
        "--output",
        refactorFirstOutput.get().asFile.absolutePath,
    )
}

val presentationStages = listOf(":demos:cli-demo", ":demos:agent-sandbox-demo")
tasks.register("presentationTest") {
    group = "verification"
    description = "Teach contracts, owned execution, supervised tools, then optional process Portals."
    dependsOn(presentationStages.map { "$it:presentationTest" })
    doFirst {
        logger.lifecycle("Presentation stages: {}. Finished Boot/Security and web examples have separate owning tasks.", presentationStages)
    }
}

tasks.register<Delete>("cleanAllTestResults") {
    group = "verification"
    description = "Deletes all modules' build/test-results directories (test, integrationTest, freshJvmTest, confinedIntegrationTest)."
    delete(
        provider {
            subprojects.map { it.layout.buildDirectory.dir("test-results") } +
                layout.buildDirectory.dir("test-results")
        },
    )
}

if (findProject(":platform") != null && findProject(":enforcer") != null) {
    val rootKernelLane = resolveKernelLane()
    val kernelExecIncludes = JacocoCoveragePolicy.kernelExecIncludes(rootKernelLane)
    val platformMainClasses =
        files(
            fileTree(layout.projectDirectory.dir("platform/build/classes/kotlin/main")),
            fileTree(layout.projectDirectory.dir("platform/build/classes/java/main")),
        )
    val platformMainSources =
        files(
            layout.projectDirectory.dir("platform/src/main/kotlin"),
            layout.projectDirectory.dir("platform/src/main/java"),
        )
    val platformCombinedExec =
        files(
            fileTree(layout.projectDirectory.dir("platform/build/jacoco")) {
                include(listOf("test.exec") + kernelExecIncludes)
            },
            fileTree(layout.projectDirectory.dir("enforcer/build/jacoco")) {
                include(listOf("test.exec") + kernelExecIncludes)
            },
            fileTree(layout.projectDirectory.dir("enforcer/build/jacoco/unit-children")) {
                include("*.exec")
            },
        )
    val platformKernelExec =
        files(
            fileTree(layout.projectDirectory.dir("platform/build/jacoco")) {
                include(listOf("test.exec") + kernelExecIncludes)
            },
            fileTree(layout.projectDirectory.dir("enforcer/build/jacoco")) {
                include(kernelExecIncludes)
            },
        )
    val jacocoPlatformCombinedReport =
        tasks.register<JacocoReport>("jacocoPlatformCombinedReport") {
            group = "verification"
            description = "Generates cross-module combined unit and kernel coverage for :platform."
            dependsOn(
                ":platform:classes",
                ":platform:processResources",
                ":platform:test",
                ":platform:integrationTest",
                ":enforcer:test",
                ":enforcer:integrationTest",
                ":enforcer:freshJvmTest",
            )
            if (rootKernelLane != "BASELINE") {
                dependsOn(":enforcer:confinedIntegrationTest")
            }
            additionalSourceDirs.setFrom(platformMainSources)
            sourceDirectories.setFrom(platformMainSources)
            classDirectories.setFrom(platformMainClasses)
            executionData.setFrom(platformCombinedExec)
        }
    val jacocoPlatformKernelReport =
        tasks.register<JacocoReport>("jacocoPlatformKernelReport") {
            group = "verification"
            description = "Generates cross-module :platform unit and kernel coverage for kernelCheck."
            dependsOn(
                ":platform:classes",
                ":platform:processResources",
                ":platform:test",
                ":platform:integrationTest",
                ":enforcer:integrationTest",
                ":enforcer:freshJvmTest",
            )
            if (rootKernelLane != "BASELINE") {
                dependsOn(":enforcer:confinedIntegrationTest")
            }
            additionalSourceDirs.setFrom(platformMainSources)
            sourceDirectories.setFrom(platformMainSources)
            classDirectories.setFrom(platformMainClasses)
            executionData.setFrom(platformKernelExec)
        }
    val jacocoPlatformKernelCoverageVerification =
        tasks.register<JacocoCoverageVerification>("jacocoPlatformKernelCoverageVerification") {
            group = "verification"
            description = "Verifies cross-module :platform + :enforcer native contract coverage."
            dependsOn(jacocoPlatformKernelReport)
            mustRunAfter(jacocoPlatformKernelReport)
            dependsOn(":platform:classes")
            classDirectories.setFrom(platformMainClasses)
            executionData.setFrom(platformKernelExec)
            violationRules {
                for (classFloor in JacocoCoveragePolicy.PLATFORM_KERNEL_CLASS_FLOORS) {
                    rule {
                        element = "CLASS"
                        includes = classFloor.includes
                        limit {
                            counter = "INSTRUCTION"
                            value = "COVEREDRATIO"
                            minimum = classFloor.minimum.toBigDecimal()
                        }
                    }
                }
            }
        }
    tasks.named("kernelCheck") {
        dependsOn(jacocoPlatformKernelCoverageVerification)
    }
    tasks.named("check") {
        dependsOn(jacocoPlatformCombinedReport, jacocoPlatformKernelCoverageVerification)
    }
}

tasks.named("check") {
    dependsOn(
        detektWarningRatchet,
        validateBacklog,
        validateDocRefs,
        verifySupportedApiSurface,
        verifyPackageTopology,
        verifyTestReflectionRatchet,
        verifyJpmsModules,
        ":platform:checkKotlinAbi",
        ":enforcer:checkKotlinAbi",
        ":profiler:checkKotlinAbi",
        ":portals:runtime:checkKotlinAbi",
        ":portals:codegen:checkKotlinAbi",
        ":portals:worker:checkKotlinAbi",
        ":sbob:schema:checkKotlinAbi",
        ":sbob:core:checkKotlinAbi",
    )
    dependsOn(
        provider {
            subprojects.flatMap { child ->
                child.tasks.names
                    .filter { it == "check" }
                    .map { child.tasks.named(it) }
            }
        },
    )
}
