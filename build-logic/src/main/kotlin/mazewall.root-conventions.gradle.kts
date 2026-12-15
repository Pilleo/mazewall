import io.mazewall.build.BuildPolicy
import io.mazewall.build.DetektWarningRatchetAction
import io.mazewall.build.ValidateBacklogAction
import io.mazewall.build.VerifyDependencyState
import io.mazewall.build.VerifyJpmsModules
import io.mazewall.build.WriteStampAction
import io.mazewall.build.resolveKernelLane
import org.gradle.api.Project
import org.gradle.api.plugins.ExtensionAware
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
                            "detektWarningRatchet",
                            "validateBacklog",
                            "validateDocRefs",
                            "verifySupportedApiSurface",
                            "verifyPackageTopology",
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
                "demos/vulnerable-web-app/gradle.lockfile",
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
        val worktreeGitDir = File(dotGit.readText().trim().removePrefix("gitdir:").trim())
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

val detektWarningModules =
    mapOf(
        "enforcer" to ":enforcer",
        "platform" to ":platform",
        "portals-codegen" to ":portals:codegen",
        "portals-worker" to ":portals:worker",
        "portals-runtime" to ":portals:runtime",
        "profiler" to ":profiler",
    )

val detektWarningRatchet =
    tasks.register("detektWarningRatchet") {
        group = "verification"
        description = "Fails when a production module adds Detekt warning-level debt"
        dependsOn(detektWarningModules.values.map { path -> "$path:detektMain" })
        val reports =
            detektWarningModules.mapValues { (_, path) ->
                project(path)
                    .layout.buildDirectory
                    .file("reports/detekt/main.xml")
                    .get()
                    .asFile
            }
        val inventories = detektWarningModules.mapValues { (inventory, _) -> file("config/detekt/warnings/$inventory.txt") }
        val stamp = layout.buildDirectory.file("verification-stamps/detekt-warning-ratchet.stamp")
        inputs.files(reports.values).withPropertyName("detektReports").withPathSensitivity(PathSensitivity.RELATIVE)
        inputs.files(inventories.values).withPropertyName("detektInventories").withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(stamp)
        doLast(DetektWarningRatchetAction(reports, inventories))
        doLast(WriteStampAction(stamp.get().asFile))
    }

val verifySupportedApiSurface =
    tasks.register("verifySupportedApiSurface") {
        group = "verification"
        description = "Rejects implementation packages and types from published Kotlin ABI snapshots"
        dependsOn(":platform:checkKotlinAbi", ":enforcer:checkKotlinAbi", ":profiler:checkKotlinAbi")
        val portalArtifacts = listOf("runtime", "codegen", "worker")
        dependsOn(portalArtifacts.map { ":portals:$it:checkKotlinAbi" })
        val portalImplementationPackages =
            listOf(
                "io/mazewall/ffi/",
                "io/mazewall/seccomp/",
                "io/mazewall/enforcer/engine/",
                "io/mazewall/profiler/engine/",
                "java/lang/foreign/",
            )
        val supportedPlatformTypes =
            setOf(
                "io/mazewall/platform/lifecycle/Pid",
                "io/mazewall/platform/lifecycle/SandboxedPath",
                "io/mazewall/platform/syscall/Arch",
                "io/mazewall/platform/syscall/SeccompAction",
                "io/mazewall/platform/syscall/Syscall",
            )
        val portalRuntimeSnapshot = file("portals/runtime/api/runtime.api")
        val portalLaunchPreparation = "io/mazewall/platform/process/JvmLaunchPreparation"
        val snapshots =
            mapOf(
                file("enforcer/api/enforcer.api") to
                    listOf(
                        "io/mazewall/enforcer/supervisor/",
                        "io/mazewall/ffi/",
                        "io/mazewall/landlock/",
                        "io/mazewall/seccomp/",
                        "io/mazewall/enforcer/engine/",
                    ),
                file("profiler/api/profiler.api") to
                    listOf(
                        "io/mazewall/profiler/engine/",
                        "io/mazewall/profiler/collector/",
                        "io/mazewall/profiler/compiler/",
                        "io/mazewall/profiler/iterative/",
                        "io/mazewall/profiler/strace/",
                        "io/mazewall/profiler/triage/",
                        "io/mazewall/profiler/tierE/",
                        "io/mazewall/profiler/ffi/",
                        "io/mazewall/ffi/",
                        "io/mazewall/seccomp/",
                    ),
            ) + portalArtifacts.associate { file("portals/$it/api/$it.api") to portalImplementationPackages }
        val internalLauncher = "io/mazewall/profiler/tierE/daemon/TierEKotlinDaemonMain"
        val platformSnapshot = file("platform/api/platform.api")
        val platformForbiddenSymbols =
            listOf(
                "io/mazewall/ffi/",
                "io/mazewall/platform/engine/",
                "io/mazewall/platform/native/",
                "io/mazewall/seccomp/",
                "java/lang/foreign/",
            )
        val stamp = layout.buildDirectory.file("verification-stamps/supported-api-surface.stamp")
        val stampFile = stamp.get().asFile
        inputs.files(snapshots.keys + platformSnapshot).withPropertyName("apiSnapshots").withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(stamp)
        doLast {
            val violations =
                snapshots
                    .flatMap { (snapshot, forbiddenSymbols) ->
                        val content = snapshot.readText().replace(internalLauncher, "")
                        forbiddenSymbols.filter(content::contains).map { "$snapshot exposes $it" }
                    }.toMutableList()
            val platformContent = platformSnapshot.readText()
            platformForbiddenSymbols
                .filter(platformContent::contains)
                .forEach { violations.add("$platformSnapshot exposes $it") }
            val platformTypePattern = Regex("""io/mazewall/platform/[\w/$]+""")
            snapshots.keys.forEach { snapshot ->
                val allowed =
                    if (snapshot == portalRuntimeSnapshot) {
                        supportedPlatformTypes + portalLaunchPreparation
                    } else {
                        supportedPlatformTypes
                    }
                platformTypePattern
                    .findAll(snapshot.readText())
                    .map { it.value.substringBefore('$') }
                    .distinct()
                    .filterNot { it in allowed }
                    .forEach { violations.add("$snapshot exposes unsupported platform type $it") }
            }
            check(violations.isEmpty()) {
                "Published API contains implementation declarations:\n${violations.joinToString("\n")}"
            }
            stampFile.parentFile.mkdirs()
            stampFile.writeText("ok\n")
        }
    }

val verifyPackageTopology =
    tasks.register("verifyPackageTopology") {
        group = "verification"
        description = "Rejects retired flat packages, split packages across published modules, and Java keywords"
        val moduleRoots =
            linkedMapOf(
                ":platform" to listOf("platform/src/main/kotlin", "platform/src/main/java").map(::file),
                ":enforcer" to listOf("enforcer/src/main/kotlin", "enforcer/src/main/java").map(::file),
                ":profiler" to listOf("profiler/src/main/kotlin", "profiler/src/main/java").map(::file),
                ":portals:runtime" to listOf("portals/runtime/src/main/kotlin", "portals/runtime/src/main/java").map(::file),
                ":portals:codegen" to listOf("portals/codegen/src/main/kotlin", "portals/codegen/src/main/java").map(::file),
                ":portals:worker" to listOf("portals/worker/src/main/kotlin", "portals/worker/src/main/java").map(::file),
            )
        val repositoryRoot = layout.projectDirectory.asFile
        val retiredPackages =
            setOf(
                "io.mazewall",
                "io.mazewall.core",
                "io.mazewall.enforcer.supervisor",
                "io.mazewall.profiler",
                "io.mazewall.profiler.engine",
                "io.mazewall.profiler.attribution",
            )
        val javaKeywords =
            setOf(
                "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class", "const",
                "continue", "default", "do", "double", "else", "enum", "extends", "final", "finally", "float",
                "for", "goto", "if", "implements", "import", "instanceof", "int", "interface", "long", "native",
                "new", "package", "private", "protected", "public", "return", "short", "static", "strictfp",
                "super", "switch", "synchronized", "this", "throw", "throws", "transient", "try", "void",
                "volatile", "while", "true", "false", "null", "_",
            )
        val stamp = layout.buildDirectory.file("verification-stamps/package-topology.stamp")
        val stampFile = stamp.get().asFile
        inputs
            .files(moduleRoots.values.flatten())
            .withPropertyName("productionSourceRoots")
            .withPathSensitivity(PathSensitivity.RELATIVE)
        outputs.file(stamp)
        doLast {
            val packagePattern = Regex("(?m)^package\\s+([A-Za-z0-9_.]+)\\s*;?\\s*$")
            val packageOwners = linkedMapOf<String, LinkedHashSet<String>>()
            val violations = mutableListOf<String>()
            for ((modulePath, roots) in moduleRoots) {
                for (root in roots) {
                    if (!root.exists()) continue
                    root
                        .walkTopDown()
                        .filter { it.isFile && (it.extension == "kt" || it.extension == "java") && it.name != "module-info.java" }
                        .forEach { source ->
                            val packageName = packagePattern.find(source.readText())?.groupValues?.get(1)
                                ?: return@forEach
                            val rel = source.relativeTo(repositoryRoot)
                            if (packageName in retiredPackages) {
                                violations += "$rel declares retired package $packageName"
                            }
                            val badSegments = packageName.split('.').filter(javaKeywords::contains)
                            if (badSegments.isNotEmpty()) {
                                violations += "$rel declares package '$packageName' containing Java keyword(s): $badSegments"
                            }
                            packageOwners.getOrPut(packageName) { linkedSetOf() }.add(modulePath)
                        }
                }
            }
            for ((pkg, owners) in packageOwners) {
                if (owners.size > 1) {
                    violations += "Split package '$pkg' across published modules ${owners.sorted()}"
                }
            }
            check(violations.isEmpty()) {
                "Package topology violations:\n${violations.joinToString("\n")}"
            }
            stampFile.parentFile.mkdirs()
            stampFile.writeText("ok\n")
        }
    }

val jpmsModulePaths = setOf(":platform", ":enforcer", ":profiler", ":portals:runtime", ":portals:worker")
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
                            id.projectPath in jpmsModulePaths
                    }
                }.files,
        )
        runtimeDependencies.from(
            runtimeConfig.incoming
                .artifactView {
                    attributes.attribute(org.gradle.api.attributes.LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, jarElement)
                    componentFilter { id ->
                        (id is org.gradle.api.artifacts.component.ProjectComponentIdentifier && id.projectPath in jpmsModulePaths) ||
                            (
                                id is org.gradle.api.artifacts.component.ModuleComponentIdentifier &&
                                    id.group in setOf("org.jetbrains.kotlin", "org.jetbrains.kotlinx", "org.jetbrains")
                            )
                    }
                }.files,
        )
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
                        "io.mazewall.profiler.tierE.daemon",
                    ),
                "io.mazewall.portal.runtime" to setOf("io.mazewall.portal"),
                "io.mazewall.portal.worker" to setOf("io.mazewall.portal.worker"),
            ),
        )
        javaHome.set(
            javaToolchains
                .launcherFor {
                    languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
                }.map { it.metadata.installationPath.asFile.absolutePath },
        )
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
                "portals/runtime/src",
                "portals/codegen/src",
                "portals/worker/src",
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
    val kernelExecIncludes =
        buildList {
            add("integrationTest.exec")
            add("freshJvmTest.exec")
            add("rootfulContainerTest.exec")
            if (rootKernelLane != "BASELINE") {
                add("confinedIntegrationTest.exec")
            }
        }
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
                rule {
                    element = "CLASS"
                    includes = listOf("io.mazewall.platform.engine.LinuxNative")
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
        verifyJpmsModules,
        ":platform:checkKotlinAbi",
        ":enforcer:checkKotlinAbi",
        ":profiler:checkKotlinAbi",
        ":portals:runtime:checkKotlinAbi",
        ":portals:codegen:checkKotlinAbi",
        ":portals:worker:checkKotlinAbi",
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
